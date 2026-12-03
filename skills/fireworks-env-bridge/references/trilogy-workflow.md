# The Fireworks Engineering Trilogy: `fbk` · `feb` · `fbd`

Together, these three zero-dependency skills cover the full AI coding engineering lifecycle across **Antigravity (AGY), Claude Code, Codex, DeepSeek Harness, Amy, T3 Code, and Orca**:

| Stage | Skill | Role | Core Outcome |
| :--- | :--- | :--- | :--- |
| **1. Workspace & Branch Isolation** | **`fireworks-branch-killer` (`fbk`)** | Lifecycle Hygiene & Recovery Vault | Audits/creates clean worktrees, prevents `.git` bloat & broken alternates, closes shipped branches safely into Recovery Vault. |
| **2. Environment & Auth Continuity** | **`fireworks-env-bridge` (`feb`)** | Gap Elimination, Scoped Leases & Memory | Locks cluster/CA pins, reuses TTL auth leases without re-prompting, validates `base64`/`double_base64` K8s Pod parity in memory, enforces `-n` & `clean-run` isolation. |
| **3. 60s Root-Cause Debugging** | **`fireworks-bug-digger` (`fbd`)** | Multi-Language Causal RCA Engine | Builds reverse fault trees, flags `[SILENT]` 503s, intersects stack frames with git diff, discovers existing E2E fixtures, auto-generates `git bisect`. |

## Connected End-to-End Handoff Protocol

1. **One-Shot Pre-Work Check (`feb trilogy`)**:
   ```bash
   feb trilogy --repo . --env dev
   ```
   Combines read-only `fbk scan` (worktree/bloat health) + `feb preflight` (leases/pins/0600 perms) + `fbd doctor` (language stack & dirty file state) into a single ordered `recommended_pipeline`.
2. **Unified Multi-Harness Guardrails (`feb hook-config`)**:
   ```bash
   feb hook-config --harness all   # Generates combined fbk + feb SessionStart & PreToolUse configs for Claude Code, AGY & Codex
   ```
3. **Isolated Local Verification (`feb clean-run` + `fbd`)**:
   - Every slice from `fbd locate-repro` and `fbd fixture-hunt` emits an `isolated_command` wrapped in `feb clean-run --cwd <repo> -- ...` (stripping `PG*`/`KUBECONFIG`/`*_TEST_*_DSN` and warning on disk `.env*` files).
   - Check live Pod parity in memory without plaintext temp files: `feb parity --repo . --env dev --from-k8s-pod /tmp/pods.json`. If `GAP` is detected, run `suggested_fbd_triage_cmd`.
4. **Zero-Copy Cluster-to-Ledger Memory (`fbd -> feb`)**:
   ```bash
   fbd k8s-baseline --repo . -n app-dev | feb ledger record --env dev --from-k8s-baseline -
   ```
5. **Ship & Safe Closure (`fbk -> feb`)**:
   - After PR merge, close the worktree via `fbk close --worktree <path> --apply`; `fbk` automatically checks `feb` state and lists any optional post-merge `feb parity` / `feb lease revoke` steps in `trilogy_next_steps`.
