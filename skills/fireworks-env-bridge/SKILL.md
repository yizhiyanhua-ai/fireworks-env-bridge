---
name: fireworks-env-bridge
description: >-
  Zero-dependency environment bridge (`feb`) eliminating local-vs-remote gaps,
  repeated authorization fatigue, and lost infra/ops metadata across AI coding
  harnesses. Combines an append-only environment ledger (cluster server/UID pins,
  CA SHA-256 & expiry, lineage, migration head), time-bounded Scoped Leases with
  SHA-256 audit receipts, declarative env.contract.json parity checks (including
  raw/base64/double_base64 encoding checks), pre-flight gates, safe env hydration,
  isolated clean-run execution, evolving recipe memory, and Fail-Closed PreToolUse
  guardrails. Use when bridging local and dev/staging/prod environments, avoiding
  repeated auth approvals, checking env/schema/image drift, or when asked to
  "对齐环境", "消除环境差异", "免重复授权", "保存环境经验", "fireworks-env-bridge", or "feb".
---

# Fireworks Env Bridge (`feb`)

Bridge the gap between **local development** and **remote infrastructure (Dev / Staging / Prod / K8s / DB)** without storing plaintext secrets, repeating authorization approvals every session, or forgetting hard-won environment metadata.

## Non-Negotiable Bridge Contract

1. **Zero Plaintext Secrets, Pin Physical Identities**:
   Never commit passwords, DSNs, kubeconfig tokens, or raw API keys. Persist only non-secret coordinates in `env-ledger.json` (`cluster_server`, `cluster_uid`, `namespace`, `ca_sha256`, `migration_head`, `git_commit`).
2. **Pre-Flight Before Auth (`feb preflight`)**:
   Before requesting human approval or touching remote clusters, run `feb preflight --repo . --env <env>` (`< 1s`) to validate `0600` non-symlink credential permissions, CA SHA-256 & expiry, cluster server pin, and active lease status.
3. **Reuse Time-Bounded Scoped Leases (`feb lease`)**:
   Instead of nagging operators on every turn, grant one **TTL-bound, scope-bound lease** (`feb lease grant --env dev --scope read:pods,read:logs --ttl 4h`) backed by SHA-256 hash-chained `receipts.jsonl`. Every parallel subagent reuses that lease until expiry.
4. **Isolate Local Unit Runs (`feb clean-run`)**:
   Never run plain unit tests with live `PG*`, `DATABASE_URL`, or `KUBECONFIG` exported in the shell. Execute isolated checks via `feb clean-run -- go test ...` (strips sensitive/remote vars and sets `GOWORK=off`).
5. **Enforce Explicit `-n` & Fail-Closed Guardrails (`feb guard`)**:
   Every remote cluster wrapper (`feb hydrate`) binds the expected `cluster_server` URL and wraps `kubectl` as `kc() { kubectl -n "<ns>" "$@"; }` so bare commands can never hit the wrong cluster or `default` namespace.

## Standard Workflow

### Step 1: Hydrate & Pre-Flight (`< 2s`)
```bash
# Check toolchain, active leases, and ledger health
python3 scripts/feb.py doctor --repo .

# Pre-flight validation before any remote access or approval request
python3 scripts/feb.py preflight --repo . --env dev --scope read:pods

# Generate safe zero-secret shell wrapper (pinned cluster + forced -n kc() + GOWORK=off)
python3 scripts/feb.py hydrate --env dev --repo . --out /tmp/feb-dev.sh
```

### Step 2: Detect Local ↔ Remote Gaps (`parity`)
```bash
python3 scripts/feb.py parity --repo . --env dev --contract env.contract.json --runtime-env-file /tmp/dev_redacted_env.txt
```
Detects missing required variables, `raw` vs `base64` vs `double_base64` Secret encoding mismatches, undocumented source env reads, `migration_head` skew, and git commit lineage lag.

### Step 3: Manage Scoped Auth Leases (Zero Repeated Approvals)
```bash
# Grant 4-hour read-only lease once
python3 scripts/feb.py lease grant --env dev --scope read:pods,read:logs,local-to-dev:pg --ttl 4h --reason "debug staging integration"

# Check / Revoke / Verify hash-chained audit receipts
python3 scripts/feb.py lease check --env dev --scope read:pods
python3 scripts/feb.py lease audit-verify
python3 scripts/feb.py lease revoke --env dev
```

### Step 4: Persist Metadata & Verified Recipes (`ledger` & `recipe`)
```bash
# Persist non-secret cluster/lineage metadata so future agents never lose context
python3 scripts/feb.py ledger record --env dev --namespace app-dev --kubeconfig ~/.kube/dev.yaml --ca-cert ./ca.crt --migration-head 0042 --git-commit a1b2c3d

# Search or learn hard-won setup & debugging recipes
python3 scripts/feb.py recipe search --query "secret base64"
python3 scripts/feb.py recipe learn --id REC-01 --title "..." --env dev --tags "pg17,e2e" --vars "PROVISION_ROOT" --command "..."
```

## Trilogy Synergy & Handoff (`fbk` · `feb` · `fbd`)

- **Workspace & Closure (`fbk`)**: Ensure clean worktrees and close shipped branches via `fbk`. Run `feb trilogy --repo . --env dev` for one-shot `fbk` + `feb` + `fbd` status, and generate combined multi-harness guardrails via `feb hook-config --trilogy --harness claude-code|agy|all`.
- **Root-Cause Debugging (`fbd`)**: Pipe cluster discovery directly into the ledger (`fbd k8s-baseline --repo . | feb ledger record --env dev --from-k8s-baseline -`), execute `fbd` repro slices via `feb clean-run`, and trigger `fbd triage` whenever `feb parity` reports `GAP` (`suggested_fbd_triage_cmd`).
- **One-Command Diagnostics**: `feb parity --repo . --env dev --from-k8s-pod /tmp/pods.json` checks live Pod config & `base64`/`double_base64` layers in memory without writing plaintext secrets to disk.

## Deep References
- [references/field-lessons-and-best-practices.md](references/field-lessons-and-best-practices.md) — Production postmortems (double-base64 Secrets, CR 1h TTL zombie pods, merge-patch snapshots, internal DNS 3-path routing, PG16+ role contracts) + Devbox/Direnv/SOPS/Testcontainers/Boundary stacks.
- [references/trilogy-workflow.md](references/trilogy-workflow.md) — How `fbk`, `feb`, and `fbd` work together end-to-end.
- [env.contract.example.json](env.contract.example.json) — Declarative EnvSpec contract template.
