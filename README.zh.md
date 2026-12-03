[English](README.md) | [中文](README.zh.md)

[真实事故教训与最佳实践](references/field-lessons-and-best-practices.md) · [三剑客联动工作流](references/trilogy-workflow.md) · [安全规范](SECURITY.md) · [更新日志](CHANGELOG.md)

<p align="center">
  <img src="assets/logo.png" alt="fireworks-env-bridge logo" width="144" />
</p>

<h1 align="center">fireworks-env-bridge (feb)</h1>

<p align="center">
  <strong>终结本地↔远程环境 Gap、告别反复授权疲劳、永不遗忘环境元数据与排坑经验。</strong><br/>
  零第三方依赖、全只读零明文密钥的环境活账本、限时限域授权租约 (Scoped Lease)、EnvSpec 契约漂移扫描与 Fail-Closed 集群防呆守卫。
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Python-3.9%2B%20零依赖-3776AB" alt="Python 3.9+ 零依赖" />
  <img src="https://img.shields.io/badge/安全原则-零明文密钥%20%2B%20物理钉扎-22c55e" alt="零明文密钥与物理钉扎" />
  <img src="https://img.shields.io/badge/授权模型-Scoped%20JIT%20Lease-FF9500" alt="Scoped JIT Lease" />
  <img src="https://img.shields.io/badge/Fireworks%20三件套-fbk%20%C2%B7%20feb%20%C2%B7%20fbd-FF5226" alt="Fireworks 三件套" />
</p>

---

![Fireworks Env Bridge Architecture](assets/diagrams/bridge-architecture.svg)

---

## 一键安装

```bash
npx -y skills add \
  yizhiyanhua-ai/fireworks-env-bridge/skills/fireworks-env-bridge \
  --agent codex claude-code -g -y --copy
```

或者本地克隆：
```bash
git clone https://github.com/yizhiyanhua-ai/fireworks-env-bridge.git
cd fireworks-env-bridge
python3 scripts/feb.py install --apply
```

---

## 核心功能与速查

```bash
# 1. 沉淀环境非密基线（自动提取 cluster server URL、CA SHA-256 指纹与到期时间）
./bin/feb ledger record --env dev --namespace app-dev --kubeconfig ~/.kube/dev.yaml --ca-cert ./ca.crt --migration-head 0042

# 2. 一次签发限时限域 Scoped Lease，TTL 内所有协同 Agent 共享复用、不再重复讨要权限
./bin/feb lease grant --env dev --scope read:pods,read:logs --ttl 4h --reason "联调排查"
./bin/feb lease audit-verify  # 校验 SHA-256 哈希链收据完整性

# 3. 任何远程动作或授权申请前 1 秒先跑 preflight 门禁（0600 权限 / CA 指纹 / Cluster Pin / 租约）
./bin/feb preflight --repo . --env dev --scope read:pods

# 4. 扫描本地与远程 Gap（缺变量、K8s Secret 单/双层 base64 错位、迁移号/代码基线偏移）
./bin/feb parity --repo . --env dev --contract env.contract.example.json

# 5. 一键生成安全装填脚本（强制绑定集群指纹断言 + 强制带 -n 的 kc() 函数 + GOWORK=off）
./bin/feb hydrate --env dev --repo . --out /tmp/feb-dev.sh

# 6. 纯净隔离运行本地测试（主动剥离 PG*/DATABASE_URL/KUBECONFIG 防止误写共享库）
./bin/feb clean-run -- go test -count=1 ./...

# 7. 检索与固化已验证环境经验配方（默认内置 8 条 K8s/Secret/CR/PG/DNS 高频配方）
./bin/feb recipe search --query "base64"
./bin/feb recipe learn --id REC-01 --title "PG 集成测试直跑" --env dev --tags "pg17,e2e" --command "..."
```
