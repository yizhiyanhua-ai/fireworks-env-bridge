import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SKILL_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SKILL_ROOT / "scripts"))
import feb  # noqa: E402


class FireworksEnvBridgeTests(unittest.TestCase):
    def test_ledger_preflight_enforces_0600_no_symlink_and_ca_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sdir = tdir / "state"
            repo = tdir / "repo"
            repo.mkdir()
            (repo / "go.work").write_text("go 1.24\n", encoding="utf-8")

            # Generate a local self-signed or dummy cert file for SHA-256 pinning
            ca = tdir / "ca.crt"
            ca.write_text("DUMMY-CA-DATA", encoding="utf-8")
            kc = tdir / "dev-kubeconfig.yaml"
            kc.write_text("apiVersion: v1\nclusters: []\n", encoding="utf-8")
            os.chmod(kc, 0o644)  # Too open -> preflight MUST reject

            rec = feb.cmd_ledger_record(
                env_name="dev",
                cluster_server="https://k8s-dev.example.internal:6443",
                namespace="app-dev",
                kubeconfig=str(kc),
                ca_cert=str(ca),
                migration_head="0042",
                state_dir=sdir,
            )
            self.assertEqual(rec["record"]["ca_sha256"], hashlib.sha256(b"DUMMY-CA-DATA").hexdigest())

            # Fails preflight due to 0644 kubeconfig permissions
            pf_bad = feb.cmd_preflight(str(repo), target_env="dev", state_dir=sdir)
            self.assertFalse(pf_bad["ready"])
            self.assertTrue(any("permissions_too_open" in b for b in pf_bad["blockers"]))

            # Fix permissions to 0600 -> passes preflight & detects go.work
            os.chmod(kc, 0o600)
            pf_ok = feb.cmd_preflight(str(repo), target_env="dev", state_dir=sdir)
            self.assertTrue(pf_ok["ready"])
            self.assertTrue(any(c.get("check") == "go_work_present" and c.get("detected") for c in pf_ok["checks"]))

            # Symlink kubeconfig MUST also be rejected
            kc_link = tdir / "kc-link.yaml"
            kc_link.symlink_to(kc)
            chk_sym = feb._check_private_file(str(kc_link))
            self.assertFalse(chk_sym["ok"])
            self.assertEqual(chk_sym["reason"], "symlink_disallowed")

    def test_scoped_lease_lifecycle_reuse_revoke_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "state"
            granted = feb.cmd_lease_grant(
                env_name="staging",
                scopes=["read:pods", "read:logs"],
                ttl="2h",
                reason="verify release canary",
                cluster_pin="https://k8s-staging.example:6443",
                state_dir=sdir,
            )
            lid = granted["lease"]["lease_id"]

            chk1 = feb.cmd_lease_check("staging", required_scope="read:pods", state_dir=sdir)
            self.assertTrue(chk1["authorized"])
            self.assertGreater(chk1["active_leases"][0]["remaining_minutes"], 100)

            chk_wrong_scope = feb.cmd_lease_check("staging", required_scope="write:deploy", state_dir=sdir)
            self.assertFalse(chk_wrong_scope["authorized"])

            audit_ok = feb.cmd_audit_verify(state_dir=sdir)
            self.assertTrue(audit_ok["ok"])
            self.assertEqual(audit_ok["entries"], 1)

            # Tamper detection check
            rpath = sdir / "receipts.jsonl"
            raw_line = rpath.read_text(encoding="utf-8")
            rpath.write_text(raw_line.replace("staging", "prod"), encoding="utf-8")
            audit_bad = feb.cmd_audit_verify(state_dir=sdir)
            self.assertFalse(audit_bad["ok"])

            # Revoke cleans active authorization
            rev = feb.cmd_lease_revoke(lease_id=lid, state_dir=sdir)
            self.assertEqual(rev["revoked_count"], 1)
            self.assertFalse(feb.cmd_lease_check("staging", required_scope="read:pods", state_dir=sdir)["authorized"])

    def test_parity_detects_missing_vars_double_base64_and_migration_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            sdir = tdir / "state"
            repo = tdir / "svc"
            (repo / "src").mkdir(parents=True)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True)

            (repo / "src" / "main.go").write_text(
                'package main\nimport "os"\nfunc main() {\n'
                '  _ = os.Getenv("APP_MODE")\n'
                '  _ = os.Getenv("UNDOCUMENTED_FLAG")\n'
                '}\n',
                encoding="utf-8",
            )
            (repo / "env.contract.json").write_text(
                json.dumps({
                    "environments": {"dev": {"expected_migration_head": "0050"}},
                    "variables": {
                        "APP_MODE": {"required_in": ["dev"], "encoding": "raw"},
                        "OIDC_HMAC_SECRET": {"required_in": ["dev"], "encoding": "double_base64"},
                    },
                }),
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)
            sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "--short", "HEAD"], text=True).strip()

            (repo / "src" / "extra.txt").write_text("ahead", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "ahead commit"], cwd=repo, check=True)

            feb.cmd_ledger_record(env_name="dev", migration_head="0048", git_commit=sha, state_dir=sdir)
            rt_env = tdir / "dev.env"
            rt_env.write_text("APP_MODE=dev\n", encoding="utf-8")

            res = feb.cmd_parity(str(repo), target_env="dev", runtime_env_file=str(rt_env), state_dir=sdir)
            self.assertTrue(res["has_gap"])
            self.assertEqual([m["var"] for m in res["missing_in_runtime"]], ["OIDC_HMAC_SECRET"])
            self.assertEqual(res["encoding_contracts"][0]["expected_encoding"], "double_base64")
            self.assertEqual([u["var"] for u in res["undocumented_code_vars"]], ["UNDOCUMENTED_FLAG"])
            self.assertTrue(res["migration_mismatch"])
            self.assertEqual(res["lineage_drift"]["local_commits_ahead"], 1)

    def test_hydrate_clean_run_recipe_and_fail_closed_guardrails(self):
        with tempfile.TemporaryDirectory() as tmp:
            sdir = Path(tmp) / "state"
            feb.cmd_ledger_record(
                env_name="dev",
                cluster_server="https://k8s-dev.example:6443",
                namespace="app-dev",
                state_dir=sdir,
            )
            hy = feb.cmd_hydrate("dev", state_dir=sdir)
            self.assertIn('FEB_EXPECTED_CLUSTER="https://k8s-dev.example:6443"', hy["script"])
            self.assertIn('_feb_assert_cluster || return 1; kubectl -n "app-dev" "$@"', hy["script"])
            self.assertIn("source ", hy["source_command"])

            # clean-run must strip PG*/DATABASE_URL/KUBECONFIG + *_TEST_DATABASE_URL / AWS_* inherited from caller environment
            env_copy = os.environ.copy()
            env_copy["PGHOST"] = "prod-db.example.internal"
            env_copy["KUBECONFIG"] = "/tmp/fake-prod-kc"
            env_copy["ACME_TEST_DATABASE_URL"] = "postgres://should-strip"
            env_copy["AWS_SECRET_ACCESS_KEY"] = "fake-secret"
            proc = subprocess.run(
                [
                    sys.executable, str(SKILL_ROOT / "scripts" / "feb.py"), "clean-run", "--",
                    sys.executable, "-c",
                    "import os; print(os.environ.get('PGHOST','CLEAN'), os.environ.get('ACME_TEST_DATABASE_URL','CLEAN'), os.environ.get('AWS_SECRET_ACCESS_KEY','CLEAN'), os.environ.get('GOWORK'))",
                ],
                env=env_copy, capture_output=True, text=True, check=True,
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["stdout"].strip(), "CLEAN CLEAN CLEAN off")
            self.assertIn("ACME_TEST_DATABASE_URL", payload["stripped_env_keys"])
            self.assertIn("AWS_SECRET_ACCESS_KEY", payload["stripped_env_keys"])

            # Guardrails:
            # 1) bare kubectl -> deny; -ndev -> allow; echo "..." -> allow
            # 2) prod apply without lease MUST hard-deny (not downgrade to ask!)
            # 3) git push --force -> deny; psql -c "DROP TABLE ..." -> deny
            self.assertEqual(feb.evaluate_guard_command("kubectl get pods", "dev", sdir)["decision"], "deny")
            self.assertEqual(feb.evaluate_guard_command("kubectl -ndev get pods", "dev", sdir)["decision"], "allow")
            self.assertEqual(feb.evaluate_guard_command('echo "kubectl delete pod"', "dev", sdir)["decision"], "allow")
            self.assertEqual(feb.evaluate_guard_command("redis-cli FLUSHALL", "dev", sdir)["decision"], "deny")
            self.assertEqual(feb.evaluate_guard_command("kubectl -n prod get pods", "prod", sdir)["decision"], "deny")
            self.assertEqual(feb.evaluate_guard_command("kubectl -n prod apply -f x.yaml", "dev", sdir)["decision"], "deny")
            self.assertEqual(feb.evaluate_guard_command("git push --force origin main", "dev", sdir)["decision"], "deny")
            self.assertEqual(feb.evaluate_guard_command('psql -c "DROP TABLE users;"', "dev", sdir)["decision"], "deny")
            self.assertEqual(feb.evaluate_guard_command("kubectl -n app-dev get pods", "dev", sdir)["decision"], "allow")

            # preflight failure MUST exit non-zero (3) from CLI
            pf_env = os.environ.copy()
            pf_env["FEB_STATE_DIR"] = str(sdir)
            pf_proc = subprocess.run(
                [sys.executable, str(SKILL_ROOT / "scripts" / "feb.py"), "preflight", "--repo", "/tmp", "--env", "prod"],
                env=pf_env, capture_output=True, text=True,
            )
            self.assertEqual(pf_proc.returncode, 3)

            # Builtin + learned recipe search including required_vars & synonyms (rls -> role/pg16)
            feb.cmd_recipe_learn("REC-CUSTOM", "Custom DB Seed", "dev", ["seed", "pg"], ["CUSTOM_SEED_ROOT"], "make seed", state_dir=sdir)
            self.assertTrue(any(r["id"] == "BR-02-SECRET-DOUBLE-BASE64" for r in feb.cmd_recipe_search("base64", state_dir=sdir)["recipes"]))
            self.assertTrue(any(r["id"] == "BR-06-PG16-ROLE-OWNERSHIP" for r in feb.cmd_recipe_search("rls", state_dir=sdir)["recipes"]))
            self.assertEqual(feb.cmd_recipe_search("CUSTOM_SEED_ROOT", state_dir=sdir)["recipes"][0]["id"], "REC-CUSTOM")

    def test_contract_init_skips_docs_and_parity_validates_double_base64_layers(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            repo = tdir / "gorepo"
            (repo / "docs-evidence" / "exp1").mkdir(parents=True)
            (repo / "src").mkdir()
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True)
            (repo / "src" / "env.go").write_text(
                'package main\nimport "os"\n'
                'const envDbDsn = "APP_PG_DSN"\n'
                'const envNoise = "ONLY"\n'
                'func f() { _ = os.Getenv(envDbDsn); _ = os.Getenv("APP_SIGNING_SECRET") }\n',
                encoding="utf-8",
            )
            (repo / "docs-evidence" / "exp1" / "oneoff.go").write_text(
                'package main\nimport "os"\nfunc x() { _ = os.Getenv("ONE_OFF_DOC_VAR") }\n',
                encoding="utf-8",
            )
            (repo / "tools").mkdir(parents=True)
            (repo / "tools" / "helper.go").write_text(
                'package main\nimport "os"\nfunc h() { _ = os.Getenv("TOOL_ONLY_VAR") }\n',
                encoding="utf-8",
            )
            (repo / "src" / "capture.go").write_text(
                'package main\nimport "os"\nfunc c() { _ = os.Getenv("E2E_CAPTURE") }\n',
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)

            sdir = tdir / "state"
            rec = feb.cmd_ledger_record("dev", git_commit="HEAD", repo=str(repo), state_dir=sdir)
            self.assertNotEqual(rec["record"]["git_commit"], "HEAD")
            self.assertGreaterEqual(len(rec["record"]["git_commit"]), 7)

            ci = feb.cmd_contract_init(str(repo))
            self.assertIn("APP_PG_DSN", ci["contract"]["variables"])
            self.assertIn("APP_SIGNING_SECRET", ci["contract"]["variables"])
            self.assertNotIn("ONE_OFF_DOC_VAR", ci["contract"]["variables"])
            self.assertNotIn("TOOL_ONLY_VAR", ci["contract"]["variables"])
            self.assertNotIn("ONLY", ci["contract"]["variables"])
            self.assertEqual(ci["contract"]["variables"]["APP_PG_DSN"]["tier"], "core")
            self.assertEqual(ci["contract"]["variables"]["E2E_CAPTURE"]["tier"], "optional_or_test")
            self.assertEqual(ci["contract"]["variables"]["E2E_CAPTURE"]["required_in"], [])
            self.assertIn("double_base64", ci["contract"]["variables"]["APP_SIGNING_SECRET"]["encoding"])

            # Without --runtime-env-file, parity must return status=UNKNOWN and exit code 4 (unless --allow-unknown)
            unk = feb.cmd_parity(str(repo), target_env="dev", state_dir=sdir)
            self.assertEqual(unk["status"], "UNKNOWN")
            self.assertFalse(unk["runtime_evaluated"])
            pa_env = os.environ.copy()
            pa_env["FEB_STATE_DIR"] = str(sdir)
            p_unk = subprocess.run(
                [sys.executable, str(SKILL_ROOT / "scripts" / "feb.py"), "parity", "--repo", str(repo), "--env", "dev"],
                env=pa_env, capture_output=True, text=True,
            )
            self.assertEqual(p_unk.returncode, 4)
            p_allow = subprocess.run(
                [sys.executable, str(SKILL_ROOT / "scripts" / "feb.py"), "parity", "--repo", str(repo), "--env", "dev", "--allow-unknown"],
                env=pa_env, capture_output=True, text=True,
            )
            self.assertEqual(p_allow.returncode, 0)

            # Verify active double_base64 mismatch detection without leaking raw value
            cfile = repo / "env.contract.json"
            cfile.write_text(
                json.dumps({
                    "variables": {
                        "APP_PG_DSN": {"required_in": ["dev"], "encoding": "raw"},
                        "APP_SIGNING_SECRET": {"required_in": ["dev"], "encoding": "double_base64"},
                    }
                }),
                encoding="utf-8",
            )
            import base64
            single_b64 = base64.b64encode(b"my-raw-hmac-secret!").decode("ascii")
            rt = tdir / "rt.env"
            rt.write_text(f"APP_PG_DSN=postgres://x\nAPP_SIGNING_SECRET={single_b64}\n", encoding="utf-8")
            pa = feb.cmd_parity(str(repo), contract_file=str(cfile), target_env="dev", runtime_env_file=str(rt), state_dir=sdir)
            self.assertTrue(pa["has_gap"])
            self.assertEqual(len(pa["encoding_mismatches"]), 1)
            self.assertEqual(pa["encoding_mismatches"][0]["detected_layers"], 1)
            self.assertNotIn("my-raw-hmac", json.dumps(pa))

            # Parity directly from offline K8s Pod JSON (zero disk env file) + clean-run disk .env warning + hook-config
            pod_json = tdir / "pod.json"
            pod_json.write_text(
                json.dumps({
                    "kind": "Pod",
                    "spec": {"containers": [{"name": "api", "env": [
                        {"name": "APP_PG_DSN", "value": "postgres://u:secret@db:5432/app"},
                        {"name": "APP_SIGNING_SECRET", "value": single_b64},
                    ]}]},
                }),
                encoding="utf-8",
            )
            pa_pod = feb.cmd_parity(str(repo), contract_file=str(cfile), target_env="dev", from_k8s_pod=str(pod_json), state_dir=sdir)
            self.assertEqual(pa_pod["status"], "GAP")
            self.assertEqual(pa_pod["runtime_source"], "k8s_pod_json")
            self.assertEqual(pa_pod["encoding_mismatches"][0]["detected_layers"], 1)
            self.assertIn("fbd triage", pa_pod["suggested_fbd_triage_cmd"])
            self.assertNotIn("my-raw-hmac", json.dumps(pa_pod))

            # Pipe fbd k8s-baseline JSON straight into feb ledger record + run feb trilogy orchestration
            kb_payload = tdir / "k8s_baseline.json"
            kb_payload.write_text(
                json.dumps({
                    "source": "pod_json_file",
                    "pods": [{"namespace": "app-staging", "containers": [{"image_id": "sha256:deadbeef", "git_match": {"matched_sha": "abc1234"}}]}],
                }),
                encoding="utf-8",
            )
            kb_rec = feb.cmd_ledger_record("staging", from_k8s_baseline=str(kb_payload), state_dir=sdir)
            self.assertEqual(kb_rec["record"]["namespace"], "app-staging")
            self.assertEqual(kb_rec["record"]["git_commit"], "abc1234")
            self.assertEqual(kb_rec["record"]["image_digest"], "sha256:deadbeef")

            tri = feb.cmd_trilogy(str(repo), target_env="dev", state_dir=sdir)
            self.assertTrue(tri["trilogy_installed"]["feb"])
            self.assertTrue(tri["recommended_pipeline"])

            (tdir / ".env").write_text("DATABASE_URL=postgres://disk-secret@db/app\n", encoding="utf-8")
            cr_env = os.environ.copy()
            cr_env["PARALLAX_AI_TEST_DUMMY"] = "should-strip-dummy"
            rc_cr, res_cr = feb.cmd_clean_run(
                [sys.executable, "-c", "import os; print(os.environ.get('PARALLAX_AI_TEST_DUMMY','CLEAN'))"],
                cwd=str(tdir),
            )
            # Test via subprocess with injected PARALLAX_AI_TEST_DUMMY
            p_dummy = subprocess.run(
                [sys.executable, str(SKILL_ROOT / "scripts" / "feb.py"), "clean-run", "--cwd", str(tdir), "--",
                 sys.executable, "-c", "import os; print(os.environ.get('PARALLAX_AI_TEST_DUMMY','CLEAN'))"],
                env=cr_env, capture_output=True, text=True, check=True,
            )
            self.assertEqual(json.loads(p_dummy.stdout)["stdout"].strip(), "CLEAN")
            self.assertEqual(rc_cr, 0)
            self.assertEqual(len(res_cr["disk_dotenv_warning"]), 1)
            self.assertIn("DATABASE_URL", res_cr["disk_dotenv_warning"][0]["sensitive_or_connection_keys"])
            self.assertNotIn("disk-secret", json.dumps(res_cr))

            hc = feb.cmd_hook_config("all", trilogy=True)
            self.assertIn("fireworks-branch-killer", json.dumps(hc))
            self.assertIn("fireworks-env-bridge", json.dumps(hc))
            self.assertTrue(hc["config"]["agy_hooks_json"]["fireworks-env-bridge"]["enabled"])
            self.assertIn("codex_hooks_json", hc["config"])
            self.assertIn("--harness plain", hc["config"]["generic_shell_hooks"]["SessionStart"])
            # Ensure CLI accepts explicit --trilogy flag
            p_hc = subprocess.run(
                [sys.executable, str(SKILL_ROOT / "scripts" / "feb.py"), "hook-config", "--harness", "codex", "--trilogy"],
                capture_output=True, text=True, check=True,
            )
            self.assertEqual(json.loads(p_hc.stdout)["harness"], "codex")

            # Verify linked git worktree (.git is a file) still resolves lineage_drift
            wt_dir = tdir / "linked-wt"
            subprocess.run(["git", "-C", str(repo), "worktree", "add", "-q", "-b", "feat-wt", str(wt_dir)], check=True)
            wt_pa = feb.cmd_parity(str(wt_dir), contract_file=str(cfile), target_env="dev", from_k8s_pod=str(pod_json), state_dir=sdir)
            self.assertTrue(wt_pa["lineage_drift"].get("local_head"))

    def test_hook_adapter_blocks_bare_kubectl_and_emits_session_context(self):
        env_copy = os.environ.copy()
        with tempfile.TemporaryDirectory() as tmp:
            env_copy["FEB_STATE_DIR"] = tmp
            p_ss = subprocess.run(
                [sys.executable, str(SKILL_ROOT / "scripts" / "hook_adapter.py"), "--event", "SessionStart"],
                input="{}", env=env_copy, capture_output=True, text=True, check=True,
            )
            self.assertIn(f"[feb v{feb.VERSION}]", p_ss.stdout)

            p_pre = subprocess.run(
                [sys.executable, str(SKILL_ROOT / "scripts" / "hook_adapter.py"), "--event", "PreToolUse"],
                input=json.dumps({"tool_input": {"command": "kubectl delete pod foo"}}),
                env=env_copy, capture_output=True, text=True, check=True,
            )
            out = json.loads(p_pre.stdout)
            self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertIn("GUARD-KUBECTL-NO-NS", out["hookSpecificOutput"]["permissionDecisionReason"])
            self.assertEqual(json.loads(p_ss.stdout)["hookSpecificOutput"]["hookEventName"], "SessionStart")

            # Verify Antigravity (agy) harness dialect for both SessionStart & PreToolUse
            p_agy_ss = subprocess.run(
                [sys.executable, str(SKILL_ROOT / "scripts" / "hook_adapter.py"), "--event", "SessionStart", "--harness", "agy"],
                input="{}", env=env_copy, capture_output=True, text=True, check=True,
            )
            self.assertIn("injectSteps", json.loads(p_agy_ss.stdout))
            p_agy_pre = subprocess.run(
                [sys.executable, str(SKILL_ROOT / "scripts" / "hook_adapter.py"), "--event", "PreToolUse", "--harness", "agy"],
                input=json.dumps({"tool_input": {"command": "kubectl delete pod foo"}}),
                env=env_copy, capture_output=True, text=True, check=True,
            )
            self.assertEqual(json.loads(p_agy_pre.stdout)["decision"], "deny")


if __name__ == "__main__":
    unittest.main(verbosity=2)
