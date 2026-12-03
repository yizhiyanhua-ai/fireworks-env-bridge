# Changelog

All notable changes to `fireworks-env-bridge` (`feb`) will be documented in this file.

## [1.3.0] - 2026-12-03

### Added (Fireworks Trilogy Tight Integration: `fbk` · `feb` · `fbd`)
- **`feb trilogy` orchestrator**: Unified read-only health & next-step pipeline combining `fbk scan` worktree status, `feb preflight`, and `fbd doctor`.
- **Direct `fbd -> feb` pipe (`--from-k8s-baseline`)**: `feb ledger record --from-k8s-baseline -` consumes `fbd k8s-baseline` JSON directly to persist namespace, matched git commit, and image digest without manual parameter copying.
- **`feb -> fbd` gap handoff (`suggested_fbd_triage_cmd`)**: `feb parity` automatically emits a targeted `fbd triage` command whenever runtime gaps or base64 mismatches occur.
- **Trilogy multi-harness hooks**: Updated `hook_adapter.py` with native Antigravity (`agy` `injectSteps`/`decision`), `claude-code` (`hookSpecificOutput` `SessionStart`), `codex`, and `plain` dialects, and upgraded `feb hook-config` (accepting both `--trilogy` and `--no-trilogy`, matching `.agents/hooks.json` schema with `enabled` + `SessionStart`/`PreToolUse` arrays, and supporting `--harness codex`).
- **Linked worktree & broader isolation**: Fixed `lineage_drift` for linked git worktrees (where `.git` is a file), updated `feb trilogy` to discover sibling worktrees via shared parent paths while avoiding `fbk close` on primary repos, broadened `clean-run` to strip project-scoped `*_TEST_*` resource vars (+ `--strip-prefix`), and added `install --link-bin`.

## [1.2.0] - 2026-12-03

### Fixed & Enhanced (from live multi-agent stress evaluation)
- **`preflight` strict exit code**: Exits with non-zero code `3` whenever `ready: false`, making `feb preflight ... && <remote-cmd>` fail-closed in shell pipelines.
- **Lexical `guard` hardening**: Added `shlex` multi-segment parsing so strings inside `echo`/`printf` no longer cause false denies; promoted `GUARD-PROD-NO-LEASE` above `ask` patterns so un-leased `prod` operations always hard-deny; added `GUARD-GIT-FORCE-PUSH`; matched `DROP/TRUNCATE` inside SQL client `-c` args cleanly.
- **Broadened `clean-run` isolation**: Strips `*_DATABASE_URL`, `*_TEST_DSN`, `*_WRITE_DSN`, `*_READ_DSN`, `*_DSN`, `AWS_*`, `GOOGLE_APPLICATION_CREDENTIALS`, and environment-scoped `SECRET`/`TOKEN` keys in addition to `PG*` / `KUBECONFIG`, plus `--keep` allowlisting.
- **Active `base64` / `double_base64` layer validation in `parity`**: Computes actual valid base64 decode layers locally in memory (zero value output) and flags `encoding_mismatches`.
- **Cleaner `contract init` & smarter `recipe search`**: Excludes `docs`/`docs-evidence`/`examples`/`fixtures`/`tools`/`scripts` by default (opt-in `--include-docs`), tags `TEST_*`/`*_CAPTURE`/`*_DEBUG` variables as `tier: "optional_or_test"`, defaults `--repo .`, searches `required_vars`, and expands common ops synonyms (`rls`, `acl`, `b64`, `cert`).
- **Fail-closed `parity` status (`UNKNOWN` vs `PASS`)**: Without `--runtime-env-file`, `feb parity` now reports `status: "UNKNOWN"` and exits with code `4` (unless `--allow-unknown` is passed), preventing false passes on empty runtime evidence; real gaps exit with `2`.
- **Zero-disk K8s Pod parity (`--from-k8s-pod`)**: Inspects offline `kubectl get pods -o json` container envs directly in memory for variable coverage and `base64`/`double_base64` layer validation without writing plaintext secrets to temporary env files.
- **Per-call cluster pin enforcement in `hydrate`**: `kc()` now re-invokes `_feb_assert_cluster` before every `kubectl` execution and emits an abort-safe `source_command`.
- **Disk `.env` leak warnings in `clean-run`**: Warns via `disk_dotenv_warning` when `.env*` files containing connection strings or secret keys exist in `cwd` (without printing secret values), alerting frameworks like `dotenv`/`godotenv`.
- **One-command `hook-config` generator**: Added `feb hook-config` emitting portable `$HOME`-based `SessionStart` and `PreToolUse` configurations, plus `prepack` `__pycache__` cleanup in `package.json`.

## [1.0.0] - 2026-12-03

### Added
- Initial release of `fireworks-env-bridge` (`feb`), completing the Fireworks AI Engineering Trilogy alongside `fbk` and `fbd`.
- **`ledger`**: Persistent non-secret metadata registry pinning `cluster_server`, `cluster_uid`, `namespace`, `ca_sha256` (+ expiry check), `migration_head`, and `git_commit`.
- **`lease`**: Time-bounded, scope-bounded JIT capability leases with tamper-evident SHA-256 hash-chained `receipts.jsonl` (`grant`, `check`, `revoke`, `audit-verify`).
- **`preflight` & `parity`**: Sub-second pre-flight checks (`0600` non-symlink kubeconfig, CA pin & expiry, `go.work`) plus declarative `env.contract.json` parity checking including `raw` / `base64` / `double_base64` Secret encoding warnings and migration/commit drift.
- **`hydrate` & `clean-run`**: Safe zero-secret shell hydration (cluster assertion + forced `-n` `kc()` wrapper) and isolated test runner stripping `PG*`/`KUBECONFIG`/`DATABASE_URL`.
- **`recipe` & `guard`**: 8 built-in field-tested recipes + self-evolving `recipe learn`, plus Fail-Closed CLI & `hook_adapter.py` guardrails blocking bare `kubectl`, Redis `FLUSH*`, destructive SQL, and unprotected `prod` mutations.
