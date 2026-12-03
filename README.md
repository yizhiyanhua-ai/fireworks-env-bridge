[English](README.md) | [中文](README.zh.md)

[Field Lessons & Best Practices](references/field-lessons-and-best-practices.md) · [Fireworks Trilogy Workflow](references/trilogy-workflow.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

<p align="center">
  <img src="assets/logo.png" alt="fireworks-env-bridge logo" width="144" />
</p>

<h1 align="center">fireworks-env-bridge</h1>

<p align="center">
  <strong>Stop re-authenticating, losing cluster metadata, and hitting local-vs-remote gaps across AI coding sessions.</strong><br/>
  Zero-dependency deterministic environment ledger, JIT scoped auth lease broker, EnvSpec parity engine, and Fail-Closed PreToolUse guardrails.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B%20Zero--Deps-3776AB" alt="Python 3.9+ Zero-Deps" />
  <img src="https://img.shields.io/badge/Secrets-Zero%20Plaintext-22c55e" alt="Zero Plaintext Secrets" />
  <img src="https://img.shields.io/badge/Auth-Scoped%20TTL%20Lease-FF9500" alt="Scoped TTL Lease" />
  <img src="https://img.shields.io/badge/Trilogy-fbk%20%C2%B7%20feb%20%C2%B7%20fbd-FF5226" alt="Fireworks Trilogy" />
</p>

---

## Why This Exists

Even with isolated worktrees (`fbk`) and 60s bug digging (`fbd`), cross-environment engineering suffers from three chronic drains:
1. **Local ↔ Remote Gaps**: Local tests accidentally inherit ambient `PG*`/`KUBECONFIG` exports, Secret encoding mismatches (`base64` vs `double_base64`), undocumented env flags, migration head skew, and stale image commits.
2. **Authorization Fatigue**: New agent windows re-ask operators for the exact same approvals or fail with `PRECONDITION_FAILED` after approval due to missing pre-flight checks.
3. **Chronic Amnesia**: Cluster URLs, forced namespaces, CA certificate SHA-256 pins, private DNS quirks, and working boot/E2E recipes evaporate whenever a terminal or harness restarts.

![Fireworks Env Bridge Architecture](assets/diagrams/bridge-architecture.svg)

---

## Installation

### Option 1: Install as an AI Agent Skill via `npx skills` (Recommended)

```bash
npx -y skills add \
  yizhiyanhua-ai/fireworks-env-bridge/skills/fireworks-env-bridge \
  --agent codex claude-code -g -y --copy
```

### Option 2: Direct Sync Script

```bash
git clone https://github.com/yizhiyanhua-ai/fireworks-env-bridge.git
cd fireworks-env-bridge
python3 scripts/feb.py install --apply
```

---

## Quick Start

```bash
# 1. Record non-secret environment metadata once (pins server URL & CA SHA-256)
./bin/feb ledger record --env dev --namespace app-dev --kubeconfig ~/.kube/dev.yaml --ca-cert ./ca.crt --migration-head 0042

# 2. Mint a time-bounded Scoped Lease (reused by all parallel subagents until expiry)
./bin/feb lease grant --env dev --scope read:pods,read:logs --ttl 4h --reason "staging validation"
./bin/feb lease audit-verify

# 3. 1-second Pre-Flight check before touching remote infra or asking for approval
./bin/feb preflight --repo . --env dev --scope read:pods

# 4. Scan local-vs-remote config, base64 encoding, migration & commit gaps
./bin/feb parity --repo . --env dev --contract env.contract.example.json

# 5. Generate safe zero-secret shell wrapper (cluster pin + forced -n kc() + GOWORK=off)
./bin/feb hydrate --env dev --repo . --out /tmp/feb-dev.sh

# 6. Run isolated local unit tests stripping accidental PG*/KUBECONFIG vars
./bin/feb clean-run -- go test -count=1 ./...

# 7. Store & search verified setup/ops recipes forever
./bin/feb recipe search --query "double base64"
./bin/feb recipe learn --id REC-01 --title "PG integration setup" --env dev --tags "pg,e2e" --command "..."
```

---

## The Fireworks Engineering Trilogy

- **`fireworks-branch-killer` (`fbk`)** — Deterministic Git worktree & branch hygiene across 7 harnesses.
- **`fireworks-env-bridge` (`feb`)** — Local-vs-remote parity, scoped JIT leases, and persistent infra memory.
- **`fireworks-bug-digger` (`fbd`)** — 60-second multi-language causal root-cause debugger.
