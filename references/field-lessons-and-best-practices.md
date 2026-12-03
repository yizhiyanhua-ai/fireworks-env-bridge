# Field Lessons & Industry Best Practices (Local ↔ Remote Env Bridge)

`fireworks-env-bridge` (`feb`) codifies both **battle-tested production incident lessons** and **modern platform engineering standards** (Backstage Golden Paths, EnvSpec/Varlock, Devbox/Direnv, Testcontainers, SOPS/`op run`, HashiCorp Boundary/Teleport JIT Leases, and Kubernetes/ArgoCD Parity).

---

## 1. Execution Mode vs. Dependency Environment Matrix
- **Rule**: Never infer external dependency targets from where the process runs. `executionMode=local` (running tests on your laptop) can target either `dependencyEnv=local` (ephemeral/Testcontainers) or `dependencyEnv=dev` (explicit bridge).
- **Enforcement**: Plain test suites must always run via `feb clean-run -- <cmd>`, stripping `PG*`, `DATABASE_URL`, `KUBECONFIG`, and `REDIS_URL` so ambient shell exports can never corrupt shared staging/dev databases.

## 2. Physical Identity Pinning Over Context Names
- **Lesson**: The classic `kubectx` outage happens because context names and aliases are mutable human labels.
- **Enforcement**: Always pin **physical identities**: `cluster_server` URL, `cluster_uid`, `namespace`, `namespace_uid`, and **CA certificate SHA-256 fingerprint**, plus enforce `0600` non-symlink kubeconfig permissions (`feb preflight`). Always wrap cluster CLI calls with `-n <namespace>` (`feb hydrate`). Never pass `--insecure-skip-tls-verify` or `sslmode=disable`.

## 3. Zero Standing Privilege & Scoped JIT Auth Leases
- **Problem**: Storing long-lived cluster-admin tokens in local `.env` violates security; conversely, re-requesting human approval on every read-only agent turn causes severe auth fatigue.
- **Solution (Boundary / Teleport / Broker Pattern)**:
  1. Run `feb preflight` first so missing prereqs fail locally in `<1s` before wasting any approval step.
  2. Human operators mint a **time-bounded, scope-bounded Lease** (`feb lease grant --env dev --scope read:pods,read:logs --ttl 4h`), backed by a SHA-256 hash-chained audit receipt (`receipts.jsonl`).
  3. All parallel subagents across harnesses reuse the active lease seamlessly until TTL expiry.

## 4. Production Infra Postmortems Baked Into `feb`

| Incident / Trap | Root Cause | Built-In `feb` Mitigation |
| :--- | :--- | :--- |
| **K8s Secret Double-Base64 Mismatch** | K8s `Secret.data` decodes 1 layer of base64; services that also run `base64.DecodeString` require `base64(base64(S))`. Single vs double mismatch causes silent `invalid_client` or crash-on-boot. | `env.contract.json` tracks `"encoding": "raw \| base64 \| double_base64"` and warns on drift via `feb parity`. |
| **CR Pull-Secret 1h TTL Zombie Pods** | Refreshing `ImagePullSecret` alone leaves existing Pods stuck in `ImagePullBackOff` (kubelet caches old creds). Checking manifests without `Accept: application/vnd.oci.image.manifest.v1+json` falsely reports `MANIFEST_UNKNOWN`. Untagged digests get GC'd. | Built-in recipe `BR-03-CR-PULL-SECRET-TTL`: pin `tag + digest`, send OCI `Accept` header, delete stuck Pods after refresh. |
| **JSON Merge Patch Array Wipeout** | `kubectl patch` / merge-patch replaces entire `containers`/`env` arrays instead of merging elements. | Guardrail `GUARD-DESTRUCTIVE-K8S` warns to take full `GET` snapshot first (`BR-04`). |
| **Private Cluster DNS (`*.internal`) Split** | Cluster CoreDNS has no `*.internal` zone; Pods rely on runtime `hostAliases` pointing to live Service ClusterIPs, whereas external probes need `curl --resolve host:port:ip --cacert ...`. | Built-in 3-path DNS checklist `BR-05-INTERNAL-DNS-3-PATHS`. |
| **PG16+ Non-Superuser `CREATE ROLE` Lockout** | Non-superuser `CREATE ROLE` inserts `grantor=postgres` rows that only true superuser can revoke; `REVOKE` + `GRANT` must happen in one atomic batch, and "migrations ran" != "runtime roles ready". | Built-in recipe `BR-06-PG16-ROLE-OWNERSHIP` + `expected_migration_head` verification in `feb parity`. |

## 5. Toolchain Parity & Secret-Free Onboarding Stack
- **Runtime Pinning**: Combine `Devbox` / Nix lockfiles + `direnv` (`.envrc`) so entering a worktree loads exact language versions without polluting global dotfiles.
- **Zero Plaintext Secrets**: Commit `.env.contract.json` + `.env.tpl` referencing `op://...` (1Password CLI `op run`) or `sops exec-env`; keep raw secrets strictly out of git and agent context windows.
- **Ephemeral Integration Dependencies**: Prefer `Testcontainers` or disposable database instances over manually shared dev state.
