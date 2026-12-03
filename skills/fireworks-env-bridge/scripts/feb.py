#!/usr/bin/env python3
"""Fireworks Env Bridge (feb) v1.0.0 — 跨环境 Gap 消除、免重复授权与元数据记忆引擎。

纯 Python 3.9+ 标准库实现，严格零明文密钥、物理身份钉扎、防错集群守卫。
核心能力：
  1. ledger    : 维护环境活账本（Cluster Server URL/UID 指纹、Namespace、CA SHA-256 与到期、Image↔Commit、DB 迁移位点）
  2. lease     : 签发/核验/吊销限时限域 Scoped Lease，并在 receipts.jsonl 记录 SHA-256 哈希链收据，消灭重复授权疲劳
  3. preflight : Auth/执行前置门禁（凭据 0600 权限+非软链、CA 指纹/有效期、Cluster Pin、GitOps 锁文件、go.work 状态）
  4. parity    : 声明式 env.contract.json 对账源码环境变量、编码格式(raw/b64/double_b64)、工具链与远端偏差
  5. hydrate   : 一键生成零明文 env shell / direnv / 强制 `-n` kubectl 包装器（带集群指纹断言）
  6. clean-run : 剥离 PG*/DATABASE_URL/KUBECONFIG 执行纯隔离本地命令，严防测试意外连上远程库
  7. recipe    : 环境运维与本地-远程连通配方自进化库（learn / search），彻底告别换窗口失忆
  8. guard     : Fail-Closed 运行时命令行守卫（拦截无 -n kubectl、未经租约操作 prod、危险 merge-patch/flush）
  9. doctor / install / version
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
from typing import Any

VERSION = "1.3.0"

SKILL_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STATE_DIR = Path.home() / ".cache" / "fireworks-env-bridge"
BUILTIN_RECIPES_PATH = SKILL_ROOT / "references" / "builtin-recipes.json"

SECRET_KEY_RE = re.compile(r"(DSN|SECRET|PASSWORD|TOKEN|PEPPER|PRIVATE|HMAC|API_KEY|SIGNING_KEY)", re.I)
PROTECTED_ENV_NAMES = {"prod", "production", "prd"}
CLEAN_STRIP_PREFIXES = ("PG", "KUBECONFIG", "DATABASE_URL", "REDIS_URL", "AWS_", "GOOGLE_APPLICATION_CREDENTIALS")
CLEAN_STRIP_SUFFIXES = ("_DATABASE_URL", "_TEST_DSN", "_WRITE_DSN", "_READ_DSN", "_DSN", "_SECRET_ACCESS_KEY", "_SESSION_TOKEN")
CLEAN_TEST_SCOPED_RE = re.compile(
    r"_(?:TEST|DEV|PROD)_(?:DATABASE|DB|DSN|PG|REDIS|KUBE|URL|HOST|PORT|ENDPOINT|PROVISION|ROOT|KEY|TOKEN|SECRET|DUMMY)\b"
)

SKIP_WALK_DIRS = {".git", "node_modules", "dist", "build", "target", "vendor", "__pycache__", ".venv"}
SKIP_SCAN_DOCS_DIRS = SKIP_WALK_DIRS | {"docs", "docs-evidence", "artifacts", "examples", "fixtures", "scratch", "tools", "scripts"}

RECIPE_SYNONYMS: dict[str, tuple[str, ...]] = {
    "rls": ("role", "pg16", "postgres", "grantor", "acl", "permission", "migration"),
    "acl": ("role", "pg16", "postgres", "grantor", "rls"),
    "b64": ("base64", "double_base64", "secret"),
    "base64": ("double_base64", "secret", "invalid_client"),
    "cert": ("ca", "tls", "kubectx", "preflight"),
    "kube": ("k8s", "kubectl", "kubeconfig", "patch"),
}

# Built-in command guardrails distilled from real multi-env postmortems
GUARD_PATTERNS: list[dict[str, Any]] = [
    {
        "id": "GUARD-KUBECTL-NO-NS",
        "decision": "deny",
        "pattern": re.compile(r"\bkubectl\b(?![^\n]*(?:\s+-n(?:\s*\S+|=)|\s+--namespace\b|\s+--all-namespaces\b|\s+-A\b|\bconfig\b|\bversion\b|\bapi-resources\b))"),
        "reason": "禁止裸跑未显式指定 `-n <namespace>` 的 kubectl 命令（防 default namespace 错删事故）。",
    },
    {
        "id": "GUARD-DESTRUCTIVE-K8S",
        "decision": "ask",
        "pattern": re.compile(r"\bkubectl\b[^\n]*\b(delete|drain|cordon|scale|rollout\s+restart|patch|apply|edit|replace)\b"),
        "reason": "检测到 K8s 变更/删除指令，需校验目标集群指纹、持有对应有效 Lease 并建议在 PATCH 前先做 GET 快照。",
    },
    {
        "id": "GUARD-REDIS-FLUSH",
        "decision": "deny",
        "pattern": re.compile(r"\bredis-cli\b[^\n]*\b(FLUSHALL|FLUSHDB)\b", re.I),
        "reason": "禁止执行全局 FLUSHALL / FLUSHDB，请使用按前缀隔离的精准测试键清理。",
    },
    {
        "id": "GUARD-DB-DROP-OR-TRUNCATE",
        "decision": "deny",
        "pattern": re.compile(r"\b(DROP\s+DATABASE|DROP\s+SCHEMA|DROP\s+TABLE|TRUNCATE\s+(?:TABLE\s+)?\w+)\b", re.I),
        "reason": "高危破坏性 SQL 操作被 Bridge 安全守卫拦截；仅允许在隔离一次性测试库通过专用脚手架执行。",
    },
    {
        "id": "GUARD-TLS-INSECURE-BYPASS",
        "decision": "ask",
        "pattern": re.compile(r"(--insecure-skip-tls-verify|\bsslmode=disable\b|\bcurl\b[^\n]*\s+-k\b)"),
        "reason": "检测到关闭 TLS/CA 校验参数；请使用显式 pinned CA 证书 (--cacert / sslmode=verify-full) 而非关闭校验。",
    },
]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(ts: str) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _parse_ttl_seconds(ttl: str) -> int:
    m = re.fullmatch(r"\s*(\d+)\s*([smhd]?)\s*", ttl.lower())
    if not m:
        raise ValueError(f"invalid TTL format: {ttl} (expected e.g. 30m, 2h, 1d)")
    val = int(m.group(1))
    unit = m.group(2) or "s"
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return val * mult


def _state_paths(state_dir: Path | None = None) -> dict[str, Path]:
    base = Path(state_dir) if state_dir else Path(os.environ.get("FEB_STATE_DIR") or DEFAULT_STATE_DIR)
    return {
        "base": base,
        "ledger": base / "env-ledger.json",
        "leases": base / "leases.json",
        "receipts": base / "receipts.jsonl",
        "recipes": base / "learned-recipes.json",
    }


def _read_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _append_receipt(receipt_path: Path, event: str, payload: dict[str, Any]) -> dict[str, Any]:
    """追加防篡改 SHA-256 哈希链收据到 receipts.jsonl（不写入任何明文密钥）。"""
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = "0" * 64
    if receipt_path.exists():
        lines = receipt_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        for raw in reversed(lines):
            if raw.strip():
                try:
                    prev_hash = json.loads(raw).get("hash", prev_hash)
                    break
                except json.JSONDecodeError:
                    break
    entry_body = {
        "ts": _iso_utc(_utc_now()),
        "event": event,
        "payload": payload,
        "prev_hash": prev_hash,
    }
    digest = hashlib.sha256(json.dumps(entry_body, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
    entry = {**entry_body, "hash": digest}
    with open(receipt_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def _run_cmd(cmd: list[str], cwd: str | None = None, env: dict[str, str] | None = None, timeout: int = 10) -> tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout, errors="replace")
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    except OSError as exc:
        return 127, "", str(exc)


def _redact_value(key: str, val: str) -> str:
    if SECRET_KEY_RE.search(key) and not val.startswith(("<secretKeyRef:", "<op:", "<sops:")):
        return "<REDACTED>"
    if "://" in val and "@" in val:
        return "<REDACTED_URI>"
    return val[:120]


def _check_private_file(path: str) -> dict[str, Any]:
    """校验敏感配置文件/kubeconfig 是否存在、非符号链接且权限严格 (<=0600)。"""
    p = Path(path).expanduser()
    if not p.exists():
        return {"ok": False, "path": str(p), "reason": "file_missing"}
    if p.is_symlink():
        return {"ok": False, "path": str(p), "reason": "symlink_disallowed"}
    if not p.is_file():
        return {"ok": False, "path": str(p), "reason": "not_a_regular_file"}
    mode = stat.S_IMODE(p.stat().st_mode)
    if mode & 0o077:
        return {"ok": False, "path": str(p), "mode": oct(mode), "reason": "permissions_too_open_expect_0600"}
    return {"ok": True, "path": str(p.resolve()), "mode": oct(mode)}


def _inspect_ca_cert(cert_path: str) -> dict[str, Any]:
    """提取 CA 公钥 SHA-256 指纹并检查过期时间预警（不依赖第三方 Python 库，优先用 openssl）。"""
    p = Path(cert_path).expanduser()
    if not p.is_file():
        return {"ok": False, "path": str(p), "reason": "cert_not_found"}
    sha_hex = ""
    not_after = ""
    days_left: int | None = None
    if shutil.which("openssl"):
        rc, out, _ = _run_cmd(["openssl", "x509", "-in", str(p), "-noout", "-fingerprint", "-sha256", "-enddate"], timeout=5)
        if rc == 0:
            for ln in out.splitlines():
                if "Fingerprint=" in ln:
                    sha_hex = ln.split("=", 1)[1].strip().replace(":", "").lower()
                elif ln.startswith("notAfter="):
                    not_after = ln.split("=", 1)[1].strip()
                    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
                        try:
                            exp = datetime.strptime(not_after, fmt).replace(tzinfo=timezone.utc)
                            days_left = int((exp - _utc_now()).total_seconds() // 86400)
                            break
                        except ValueError:
                            continue
    if not sha_hex:
        sha_hex = hashlib.sha256(p.read_bytes()).hexdigest()
    return {
        "ok": days_left is None or days_left > 0,
        "path": str(p),
        "sha256": sha_hex,
        "not_after": not_after,
        "days_until_expiry": days_left,
        "expiring_soon": days_left is not None and days_left <= 14,
    }


def _kubeconfig_server_url(kubeconfig: str) -> str:
    if not shutil.which("kubectl") or not os.path.isfile(kubeconfig):
        return ""
    rc, out, _ = _run_cmd(
        ["kubectl", "--kubeconfig", kubeconfig, "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"],
        timeout=6,
    )
    return out.strip() if rc == 0 else ""


# ---------------------------------------------------------------------------
# 1. Ledger (Persistent Environment Metadata & Lineage Registry)
# ---------------------------------------------------------------------------

def _parse_k8s_baseline_payload(src: str) -> dict[str, str]:
    """解析 `fbd k8s-baseline` 的 JSON 文件或 stdin `-`，提取非密坐标与 commit/digest。"""
    if not src:
        return {}
    try:
        raw_text = sys.stdin.read() if src == "-" else Path(src).read_text(encoding="utf-8", errors="ignore")
        obj = json.loads(raw_text)
    except (OSError, json.JSONDecodeError):
        return {}
    pods = obj.get("pods") or []
    pod0 = pods[0] if isinstance(pods, list) and pods else {}
    c0 = (pod0.get("containers") or [{}])[0] if isinstance(pod0.get("containers"), list) and pod0.get("containers") else {}
    gm = c0.get("git_match") or {}
    return {
        "namespace": str(pod0.get("namespace") or ""),
        "git_commit": str(gm.get("matched_sha") or ""),
        "image_digest": str(c0.get("image_id") or c0.get("image") or ""),
        "notes": f"synced_from=fbd_k8s_baseline source={obj.get('source', 'unknown')}",
    }


def cmd_ledger_record(
    env_name: str,
    cluster_server: str = "",
    cluster_uid: str = "",
    namespace: str = "",
    namespace_uid: str = "",
    kubeconfig: str = "",
    ca_cert: str = "",
    ca_sha256: str = "",
    registry: str = "",
    migration_head: str = "",
    image_digest: str = "",
    git_commit: str = "",
    notes: str = "",
    repo: str = "",
    from_k8s_baseline: str = "",
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """将已核实的非密环境元数据持久化写入 env-ledger.json（支持直吞 fbd k8s-baseline 输出管道）。"""
    sp = _state_paths(state_dir)
    ledger = _read_json(sp["ledger"], {"version": VERSION, "environments": {}})
    envs = ledger.setdefault("environments", {})
    rec = dict(envs.get(env_name, {}))

    if from_k8s_baseline:
        kb = _parse_k8s_baseline_payload(from_k8s_baseline)
        namespace = namespace or kb.get("namespace", "")
        git_commit = git_commit or kb.get("git_commit", "")
        image_digest = image_digest or kb.get("image_digest", "")
        notes = notes or kb.get("notes", "")

    if git_commit and not re.fullmatch(r"[0-9a-f]{7,40}", git_commit):
        git_cwd = repo if (repo and os.path.isdir(repo)) else os.getcwd()
        rc, sha_out, _ = _run_cmd(["git", "-C", git_cwd, "rev-parse", "--short", git_commit], timeout=4)
        if rc == 0 and sha_out.strip():
            git_commit = sha_out.strip()

    if kubeconfig and not cluster_server:
        detected_srv = _kubeconfig_server_url(str(Path(kubeconfig).expanduser()))
        if detected_srv:
            cluster_server = detected_srv

    cert_info = _inspect_ca_cert(ca_cert) if ca_cert else {}
    updates = {
        "execution_mode": rec.get("execution_mode") or ("local" if env_name == "local" else "remote"),
        "cluster_server": cluster_server or rec.get("cluster_server", ""),
        "cluster_uid": cluster_uid or rec.get("cluster_uid", ""),
        "namespace": namespace or rec.get("namespace", ""),
        "namespace_uid": namespace_uid or rec.get("namespace_uid", ""),
        "kubeconfig_path": str(Path(kubeconfig).expanduser()) if kubeconfig else rec.get("kubeconfig_path", ""),
        "ca_cert_path": str(Path(ca_cert).expanduser()) if ca_cert else rec.get("ca_cert_path", ""),
        "ca_sha256": cert_info.get("sha256") or ca_sha256 or rec.get("ca_sha256", ""),
        "ca_not_after": cert_info.get("not_after") or rec.get("ca_not_after", ""),
        "registry": registry or rec.get("registry", ""),
        "migration_head": migration_head or rec.get("migration_head", ""),
        "image_digest": image_digest or rec.get("image_digest", ""),
        "git_commit": git_commit or rec.get("git_commit", ""),
        "notes": notes or rec.get("notes", ""),
        "updated_at": _iso_utc(_utc_now()),
    }
    envs[env_name] = updates
    ledger["updated_at"] = _iso_utc(_utc_now())
    _write_json(sp["ledger"], ledger)
    _append_receipt(sp["receipts"], "ledger_record", {"env": env_name, "namespace": updates["namespace"], "migration_head": updates["migration_head"]})
    return {"saved_to": str(sp["ledger"]), "env": env_name, "record": updates, "cert_check": cert_info or None}


def cmd_ledger_show(env_name: str | None = None, state_dir: Path | None = None) -> dict[str, Any]:
    sp = _state_paths(state_dir)
    ledger = _read_json(sp["ledger"], {"version": VERSION, "environments": {}})
    envs = ledger.get("environments", {})
    if env_name:
        return {"ledger_path": str(sp["ledger"]), "env": env_name, "record": envs.get(env_name)}
    return {"ledger_path": str(sp["ledger"]), "environments": envs}


# ---------------------------------------------------------------------------
# 2. Scoped Lease (Eliminate Repeated Authorization Friction)
# ---------------------------------------------------------------------------

def cmd_lease_grant(
    env_name: str,
    scopes: list[str],
    ttl: str = "4h",
    granted_by: str = "human-operator",
    reason: str = "",
    cluster_pin: str = "",
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """签发一次限时限域 Capability Lease，TTL 内所有同机器协同 Agent 自动复用、免重批。"""
    sp = _state_paths(state_dir)
    ttl_sec = _parse_ttl_seconds(ttl)
    now = _utc_now()
    exp = now + timedelta(seconds=ttl_sec)

    # Auto-inherit pinned cluster server from ledger when omitted
    if not cluster_pin:
        ledger = _read_json(sp["ledger"], {"environments": {}})
        cluster_pin = (ledger.get("environments", {}).get(env_name) or {}).get("cluster_server", "")

    clean_scopes = sorted({s.strip() for s in scopes if s.strip()})
    if not clean_scopes:
        raise ValueError("at least one capability scope is required (e.g. read:pods,read:logs)")

    lease_id = f"lease-{env_name}-{hashlib.sha256(f'{env_name}:{clean_scopes}:{now.isoformat()}'.encode()).hexdigest()[:10]}"
    lease_obj = {
        "lease_id": lease_id,
        "env": env_name,
        "scopes": clean_scopes,
        "cluster_pin": cluster_pin,
        "granted_by": granted_by,
        "reason": reason[:200],
        "issued_at": _iso_utc(now),
        "expires_at": _iso_utc(exp),
        "revoked": False,
    }
    store = _read_json(sp["leases"], {"leases": []})
    # Prune expired entries while keeping active ones
    active_list = [l for l in store.get("leases", []) if not l.get("revoked") and (_parse_iso(l.get("expires_at", "")) or now) > now]
    active_list.append(lease_obj)
    store["leases"] = active_list
    _write_json(sp["leases"], store)
    receipt = _append_receipt(sp["receipts"], "lease_grant", {"lease_id": lease_id, "env": env_name, "scopes": clean_scopes, "expires_at": lease_obj["expires_at"]})
    return {"lease": lease_obj, "receipt_hash": receipt["hash"], "leases_file": str(sp["leases"])}


def cmd_lease_check(env_name: str, required_scope: str | None = None, state_dir: Path | None = None) -> dict[str, Any]:
    sp = _state_paths(state_dir)
    now = _utc_now()
    store = _read_json(sp["leases"], {"leases": []})
    valid: list[dict[str, Any]] = []
    for l in store.get("leases", []):
        if l.get("revoked") or l.get("env") != env_name:
            continue
        exp = _parse_iso(l.get("expires_at", ""))
        if not exp or exp <= now:
            continue
        l_scopes = set(l.get("scopes") or [])
        if required_scope and required_scope not in l_scopes and "*" not in l_scopes:
            continue
        rem_min = int((exp - now).total_seconds() // 60)
        valid.append({**l, "remaining_minutes": rem_min})
    return {"env": env_name, "required_scope": required_scope, "authorized": bool(valid), "active_leases": valid}


def cmd_lease_revoke(env_name: str | None = None, lease_id: str | None = None, state_dir: Path | None = None) -> dict[str, Any]:
    sp = _state_paths(state_dir)
    store = _read_json(sp["leases"], {"leases": []})
    revoked_ids = []
    for l in store.get("leases", []):
        if (lease_id and l.get("lease_id") == lease_id) or (env_name and not lease_id and l.get("env") == env_name):
            if not l.get("revoked"):
                l["revoked"] = True
                revoked_ids.append(l["lease_id"])
    _write_json(sp["leases"], store)
    _append_receipt(sp["receipts"], "lease_revoke", {"revoked": revoked_ids})
    return {"revoked_count": len(revoked_ids), "revoked_ids": revoked_ids}


def cmd_audit_verify(state_dir: Path | None = None) -> dict[str, Any]:
    """校验 receipts.jsonl 的全链 SHA-256 完整性。"""
    sp = _state_paths(state_dir)
    rp = sp["receipts"]
    if not rp.exists():
        return {"ok": True, "entries": 0, "receipts_path": str(rp)}
    prev = "0" * 64
    cnt = 0
    for idx, raw in enumerate(rp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        if not raw.strip():
            continue
        cnt += 1
        obj = json.loads(raw)
        if obj.get("prev_hash") != prev:
            return {"ok": False, "broken_line": idx, "reason": "prev_hash_mismatch"}
        body = {"ts": obj["ts"], "event": obj["event"], "payload": obj["payload"], "prev_hash": obj["prev_hash"]}
        expected = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
        if obj.get("hash") != expected:
            return {"ok": False, "broken_line": idx, "reason": "digest_tampered"}
        prev = expected
    return {"ok": True, "entries": cnt, "head_hash": prev, "receipts_path": str(rp)}


# ---------------------------------------------------------------------------
# 3. Pre-Flight Gate & Contract Parity (local <-> remote Gap Detection)
# ---------------------------------------------------------------------------

def _scan_source_env_vars(repo: str, include_docs: bool = False) -> dict[str, list[str]]:
    env_call_re = re.compile(
        r'(?:os\.Getenv|Getenv|os\.environ(?:\.get)?\[?|std::env::(?:var|option_env!)|env!|System\.getenv)\(\s*["\']([A-Z][A-Z0-9_]{3,})["\']|'
        r'(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]{3,})|'
        r'const\s+env[A-Z]\w*\s*=\s*["\']([A-Z][A-Z0-9_]{4,})["\']'
    )
    ignore = {"PATH", "HOME", "USER", "SHELL", "PWD", "TERM", "LANG", "TMPDIR", "ONLY", "AVAIL"}
    std_single_word = {"PORT", "HOST", "MODE", "DEBUG", "ENV"}
    skip_dirs = SKIP_WALK_DIRS if include_docs else SKIP_SCAN_DOCS_DIRS
    found: dict[str, list[str]] = {}
    exts = (".go", ".py", ".ts", ".tsx", ".js", ".mjs", ".rs", ".java", ".kt")
    for dp, dns, fns in os.walk(repo):
        dns[:] = [d for d in dns if d not in skip_dirs]
        for fn in fns:
            if not fn.endswith(exts) or "_test." in fn or ".test." in fn or fn.startswith("test_"):
                continue
            fp = os.path.join(dp, fn)
            rel = os.path.relpath(fp, repo)
            try:
                with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                    for lineno, line in enumerate(f, 1):
                        for m in env_call_re.finditer(line):
                            var = m.group(1) or m.group(2) or m.group(3)
                            if var and var not in ignore and ("_" in var or var in std_single_word):
                                found.setdefault(var, []).append(f"{rel}:{lineno}")
            except OSError:
                continue
    return {k: found[k][:3] for k in sorted(found)}


def _load_env_file_vars(env_file: str, redact: bool = True) -> dict[str, str]:
    """解析 JSON / .env；仅在内部进行 base64 层数校验时可选保留原始值，绝不返回明文。"""
    out: dict[str, str] = {}
    p = Path(env_file)
    if not p.is_file():
        return out
    fmt = lambda k, v: _redact_value(k, v) if redact else v
    raw = p.read_text(encoding="utf-8", errors="ignore").strip()
    if raw.startswith(("[", "{")):
        try:
            obj = json.loads(raw)
            items = obj if isinstance(obj, list) else obj.get("env", obj.get("variables", []))
            if isinstance(items, dict):
                return {str(k): fmt(str(k), str(v)) for k, v in items.items()}
            for it in items:
                if isinstance(it, dict) and "name" in it:
                    k = str(it["name"]).strip()
                    v = str(it.get("value") or it.get("valueFrom") or "<set>")
                    out[k] = fmt(k, v)
            return out
        except json.JSONDecodeError:
            pass
    for ln in raw.splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip().lstrip("export ").strip()
        if re.match(r"^[A-Z][A-Z0-9_]{2,}$", k):
            out[k] = fmt(k, v.strip().strip('"').strip("'"))
    return out


def _detect_base64_layers(val: str) -> int:
    """不输出任何原值：仅判定字符串能被合法标准 base64 连续解码几次（0、1 或 2 层）。"""
    cur = val.strip()
    if not cur or cur.startswith(("<", "op://", "sops:")):
        return -1
    layers = 0
    for _ in range(2):
        # Standard base64 length must be multiple of 4 and valid charset
        if len(cur) < 4 or len(cur) % 4 != 0:
            break
        try:
            raw_bytes = base64.b64decode(cur.encode("ascii"), validate=True)
        except Exception:
            break
        layers += 1
        try:
            cur = raw_bytes.decode("ascii").strip()
        except UnicodeDecodeError:
            break
    return layers


def _load_k8s_pod_env_vars(pod_json_file: str, redact: bool = True) -> dict[str, str]:
    """从离线 `kubectl get pods -o json` / Pod JSON 中提取 container env（仅内存中做 layer 检测，绝不落盘）。"""
    out: dict[str, str] = {}
    p = Path(pod_json_file)
    if not p.is_file():
        return out
    try:
        obj = json.loads(p.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        return out
    items = obj.get("items") if isinstance(obj.get("items"), list) else ([obj] if obj.get("kind") == "Pod" or "spec" in obj else [])
    for pod in items:
        for c in ((pod.get("spec") or {}).get("containers") or []):
            for e in (c.get("env") or []):
                ek = str(e.get("name") or "").strip()
                if not ek:
                    continue
                if "valueFrom" in e:
                    sref = (e["valueFrom"] or {}).get("secretKeyRef") or {}
                    cref = (e["valueFrom"] or {}).get("configMapKeyRef") or {}
                    out[ek] = f"<secretKeyRef:{sref.get('name', '?')}>" if sref else f"<configMap:{cref.get('name', '?')}>"
                elif "value" in e:
                    raw_val = str(e.get("value") or "")
                    out[ek] = _redact_value(ek, raw_val) if redact else raw_val
    return out


def cmd_parity(
    repo: str,
    contract_file: str | None = None,
    target_env: str = "dev",
    runtime_env_file: str | None = None,
    from_k8s_pod: str | None = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """比对本地代码、声明式 env.contract.json 与远端/K8s Pod 快照之间的 Gap（配置、编码层数、迁移与代码基线）。"""
    repo_abs = os.path.abspath(repo)
    cpath = Path(contract_file) if contract_file else Path(repo_abs) / "env.contract.json"
    contract = _read_json(cpath, {}) if cpath.exists() else {}

    code_vars = _scan_source_env_vars(repo_abs)
    runtime_vars: dict[str, str] = {}
    raw_runtime: dict[str, str] = {}
    if runtime_env_file:
        runtime_vars.update(_load_env_file_vars(runtime_env_file, redact=True))
        raw_runtime.update(_load_env_file_vars(runtime_env_file, redact=False))
    if from_k8s_pod:
        runtime_vars.update(_load_k8s_pod_env_vars(from_k8s_pod, redact=True))
        raw_runtime.update(_load_k8s_pod_env_vars(from_k8s_pod, redact=False))
    runtime_evaluated = bool(runtime_env_file or from_k8s_pod)
    spec_vars = contract.get("variables") or {}

    missing_in_runtime = []
    encoding_warnings = []
    encoding_mismatches = []
    undocumented_in_contract = []

    for var, meta in spec_vars.items():
        req_envs = meta.get("required_in") or []
        must_have = "*" in req_envs or target_env in req_envs
        enc = meta.get("encoding", "raw")
        if runtime_evaluated and must_have and var not in runtime_vars:
            missing_in_runtime.append({"var": var, "encoding": enc, "description": meta.get("description", "")})
        if enc in ("base64", "double_base64"):
            encoding_warnings.append({
                "var": var,
                "expected_encoding": enc,
                "note": "K8s Secret.data 本身会解一层 base64；消费侧若再 base64 解码需严格按 double_base64 矩阵核对。",
            })
            if runtime_evaluated and var in raw_runtime:
                det_layers = _detect_base64_layers(raw_runtime[var])
                expected_layers = 1 if enc == "base64" else 2
                if det_layers != -1 and det_layers < expected_layers:
                    encoding_mismatches.append({
                        "var": var,
                        "expected_encoding": enc,
                        "expected_layers": expected_layers,
                        "detected_layers": det_layers,
                        "note": "实际运行值可解 base64 层数不足（严格不回显原值），将引发静默认证失败或拒绝启动。",
                    })
    del raw_runtime

    if contract:
        for var, locs in code_vars.items():
            if var not in spec_vars:
                undocumented_in_contract.append({"var": var, "locations": locs})
    elif runtime_evaluated:
        for var, locs in code_vars.items():
            if var not in runtime_vars:
                missing_in_runtime.append({"var": var, "encoding": "secret_check_needed" if SECRET_KEY_RE.search(var) else "raw", "locations": locs})

    # Check ledger baseline drift (migration & git commit distance; use exists() for linked worktrees where .git is a file)
    sp = _state_paths(state_dir)
    ledger = _read_json(sp["ledger"], {"environments": {}})
    env_rec = ledger.get("environments", {}).get(target_env) or {}
    lineage_drift: dict[str, Any] = {}
    if env_rec.get("git_commit") and os.path.exists(os.path.join(repo_abs, ".git")):
        rc, head_sha, _ = _run_cmd(["git", "-C", repo_abs, "rev-parse", "--short", "HEAD"], timeout=4)
        rc2, ahead_cnt, _ = _run_cmd(["git", "-C", repo_abs, "rev-list", "--count", f"{env_rec['git_commit']}..HEAD"], timeout=4)
        lineage_drift = {
            "remote_commit": env_rec["git_commit"],
            "local_head": head_sha.strip() if rc == 0 else "",
            "local_commits_ahead": int(ahead_cnt.strip()) if rc2 == 0 and ahead_cnt.strip().isdigit() else None,
            "remote_migration_head": env_rec.get("migration_head", ""),
        }

    # Verify expected contract migration vs remote ledger
    expected_mig = (contract.get("environments", {}).get(target_env) or {}).get("expected_migration_head", "")
    mig_mismatch = bool(expected_mig and env_rec.get("migration_head") and expected_mig != env_rec.get("migration_head"))

    has_gap = bool(missing_in_runtime or encoding_mismatches or mig_mismatch)
    if has_gap:
        status = "GAP"
    elif not runtime_evaluated:
        status = "UNKNOWN"
    else:
        status = "PASS"

    suggested_fbd = None
    if has_gap:
        trilogy = _discover_trilogy_skills()
        fbd_cmd = trilogy["fbd"]["cmd"]
        gap_vars = [m["var"] for m in missing_in_runtime[:3]] + [m["var"] for m in encoding_mismatches[:3]]
        hint_arg = ",".join(dict.fromkeys(gap_vars)) if gap_vars else "migration"
        suggested_fbd = f"{fbd_cmd} triage --repo {shlex.quote(repo_abs)} --hint {shlex.quote(hint_arg)} --json"

    return {
        "repo": repo_abs,
        "target_env": target_env,
        "status": status,
        "runtime_evaluated": runtime_evaluated,
        "runtime_source": (
            "env_file+k8s_pod_json" if (runtime_env_file and from_k8s_pod)
            else ("k8s_pod_json" if from_k8s_pod else ("env_file" if runtime_env_file else None))
        ),
        "contract_loaded": bool(contract),
        "contract_path": str(cpath) if cpath.exists() else None,
        "code_vars_count": len(code_vars),
        "code_vars_sample": dict(list(code_vars.items())[:25]),
        "missing_in_runtime": missing_in_runtime,
        "undocumented_code_vars": undocumented_in_contract[:20],
        "encoding_contracts": encoding_warnings,
        "encoding_mismatches": encoding_mismatches,
        "migration_mismatch": mig_mismatch,
        "expected_migration_head": expected_mig or None,
        "lineage_drift": lineage_drift,
        "has_gap": has_gap,
        "suggested_fbd_triage_cmd": suggested_fbd,
    }


def cmd_contract_init(repo: str = ".", out_file: str | None = None, include_docs: bool = False) -> dict[str, Any]:
    """扫描源码 Env 读取点并自动生成零明文 env.contract.json 契约骨架（区分核心配置与测试/调试开关，默认仅预览，传 --out 写入）。"""
    repo_abs = os.path.abspath(repo)
    code_vars = _scan_source_env_vars(repo_abs, include_docs=include_docs)
    variables: dict[str, Any] = {}
    optional_re = re.compile(r"(^TEST_|_TEST$|_CAPTURE$|_DEBUG$|^DEV_SKIP_|^MOCK_)")
    for var, locs in code_vars.items():
        enc = "base64_or_double_base64_verify" if re.search(r"(SECRET|HMAC|SIGNING_KEY|KEK|PEPPER)", var) else "raw"
        is_opt = bool(optional_re.search(var))
        variables[var] = {
            "required_in": [] if is_opt else ["dev"],
            "tier": "optional_or_test" if is_opt else "core",
            "encoding": enc,
            "locations": locs,
        }
    contract_doc = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "service": os.path.basename(repo_abs),
        "environments": {
            "local": {"execution_mode": "local", "dependency_env": "local"},
            "dev": {"execution_mode": "remote", "dependency_env": "dev", "expected_migration_head": ""},
        },
        "variables": variables,
    }
    if out_file:
        _write_json(Path(out_file), contract_doc)
    return {"variables_discovered": len(variables), "written_to": out_file, "contract": contract_doc}


def cmd_preflight(
    repo: str,
    target_env: str = "dev",
    required_scope: str | None = None,
    state_dir: Path | None = None,
) -> dict[str, Any]:
    """执行/授权前 1 秒只读预检：检查租约、私钥权限、CA 指纹与过期、GitOps 锁与 go.work。"""
    repo_abs = os.path.abspath(repo)
    sp = _state_paths(state_dir)
    ledger = _read_json(sp["ledger"], {"environments": {}})
    rec = (ledger.get("environments") or {}).get(target_env) or {}

    checks: list[dict[str, Any]] = []
    blockers: list[str] = []

    # 1. Lease check (Tier 0 local requires no lease; remote envs check lease when scope given or protected)
    lease_res = cmd_lease_check(target_env, required_scope=required_scope, state_dir=state_dir)
    if target_env != "local" and (required_scope or target_env in PROTECTED_ENV_NAMES):
        ok = lease_res["authorized"]
        checks.append({"check": "scoped_lease", "ok": ok, "active_leases": len(lease_res["active_leases"])})
        if not ok:
            blockers.append(f"missing_active_lease(env={target_env}, scope={required_scope or 'any'})")

    # 2. Private kubeconfig permissions & server fingerprint pin
    kc_path = rec.get("kubeconfig_path") or os.environ.get("KUBECONFIG", "")
    if kc_path:
        fchk = _check_private_file(kc_path)
        checks.append({"check": "kubeconfig_private_file", **fchk})
        if not fchk["ok"]:
            blockers.append(f"kubeconfig_invalid({fchk['reason']})")
        elif rec.get("cluster_server"):
            actual_srv = _kubeconfig_server_url(fchk["path"])
            if actual_srv and actual_srv != rec["cluster_server"]:
                checks.append({"check": "cluster_server_pin", "ok": False, "expected": rec["cluster_server"], "actual": actual_srv})
                blockers.append("cluster_server_fingerprint_mismatch")
            elif actual_srv:
                checks.append({"check": "cluster_server_pin", "ok": True, "server": actual_srv})

    # 3. CA cert sha256 pin & expiration warning
    if rec.get("ca_cert_path"):
        ca_chk = _inspect_ca_cert(rec["ca_cert_path"])
        pin_ok = (not rec.get("ca_sha256")) or (ca_chk.get("sha256") == rec.get("ca_sha256", "").lower())
        ca_chk["pin_matches"] = pin_ok
        checks.append({"check": "ca_cert", **ca_chk})
        if not ca_chk["ok"] or not pin_ok:
            blockers.append("ca_cert_expired_or_pin_mismatch")

    # 4. Repo go.work or active lock file detection
    has_gowork = any((p / "go.work").exists() for p in (Path(repo_abs), Path(repo_abs).parent))
    checks.append({"check": "go_work_present", "detected": has_gowork, "hint": "set GOWORK=off for isolated unit/package tests" if has_gowork else ""})

    return {
        "ready": len(blockers) == 0,
        "target_env": target_env,
        "blockers": blockers,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# 4. Hydrate & Clean-Run (Zero-Friction Shell & Isolation)
# ---------------------------------------------------------------------------

def cmd_hydrate(env_name: str, repo: str | None = None, out_file: str | None = None, state_dir: Path | None = None) -> dict[str, Any]:
    """生成安全非密 Env 装填脚本（含集群指纹断言 + 强制 `-n` kc() 包装器 + GOWORK 处理）。"""
    sp = _state_paths(state_dir)
    ledger = _read_json(sp["ledger"], {"environments": {}})
    rec = (ledger.get("environments") or {}).get(env_name) or {}

    ns = rec.get("namespace") or f"app-{env_name}"
    srv = rec.get("cluster_server", "")
    kc_path = rec.get("kubeconfig_path", "")
    reg = rec.get("registry", "")

    lines = [
        "#!/usr/bin/env bash",
        f"# Generated by fireworks-env-bridge (feb hydrate) for env={env_name}",
        "# Contains ZERO raw secrets (only pinned paths, cluster fingerprints, and safe wrappers).",
        f'export FEB_ACTIVE_ENV="{env_name}"',
        f'export FEB_TARGET_NAMESPACE="{ns}"',
    ]
    if reg:
        lines.append(f'export FEB_REGISTRY="{reg}"')
    if kc_path:
        lines.append(f'export KUBECONFIG="${{KUBECONFIG:-{kc_path}}}"')
    if srv:
        lines.extend([
            f'export FEB_EXPECTED_CLUSTER="{srv}"',
            '_feb_assert_cluster() {',
            '  if command -v kubectl >/dev/null 2>&1 && [ -f "${KUBECONFIG:-}" ]; then',
            '    local _feb_srv',
            '    _feb_srv="$(kubectl config view --kubeconfig "$KUBECONFIG" --minify -o jsonpath=\'{.clusters[0].cluster.server}\' 2>/dev/null || true)"',
            '    if [ -n "$_feb_srv" ] && [ "$_feb_srv" != "$FEB_EXPECTED_CLUSTER" ]; then',
            '      echo "[feb] FATAL: Cluster fingerprint mismatch: got=$_feb_srv expected=$FEB_EXPECTED_CLUSTER" >&2',
            '      return 1',
            '    fi',
            '  fi',
            '}',
            '_feb_assert_cluster || return 1 2>/dev/null || exit 1',
            f'kc() {{ _feb_assert_cluster || return 1; kubectl -n "{ns}" "$@"; }}  # Re-verify cluster pin & enforce namespace on every call',
        ])
    else:
        lines.append(f'kc() {{ kubectl -n "{ns}" "$@"; }}  # Enforce explicit namespace on every kubectl call')
    if repo and any((p / "go.work").exists() for p in (Path(repo).resolve(), Path(repo).resolve().parent)):
        lines.append('export GOWORK="${GOWORK:-off}"')

    script = "\n".join(lines) + "\n"
    if out_file:
        Path(out_file).write_text(script, encoding="utf-8")
        os.chmod(out_file, 0o644)
    src_target = out_file or f"/tmp/feb-{env_name}.env"
    return {
        "env": env_name,
        "namespace": ns,
        "cluster_pin": srv,
        "written_to": out_file,
        "source_command": f"source {src_target} || return 1 2>/dev/null || exit 1",
        "script": script,
    }


def _should_strip_env_var(key: str, keep_set: set[str], extra_prefixes: tuple[str, ...] = ()) -> bool:
    if key in keep_set:
        return False
    if extra_prefixes and key.startswith(extra_prefixes):
        return True
    if key.startswith(CLEAN_STRIP_PREFIXES) or key.endswith(CLEAN_STRIP_SUFFIXES):
        return True
    if CLEAN_TEST_SCOPED_RE.search(key):
        return True
    if SECRET_KEY_RE.search(key) and ("TEST_" in key or "DEV_" in key or "PROD_" in key):
        return True
    return False


def _scan_disk_dotenv_warnings(cwd: str | None) -> list[dict[str, Any]]:
    """只读检查工作目录是否存在会被框架自动加载的磁盘 .env* 文件（绝不回显明文值）。"""
    base = Path(cwd or os.getcwd()).resolve()
    warnings: list[dict[str, Any]] = []
    for name in (".env", ".env.local", ".env.dev", ".env.development", ".env.prod", ".env.production"):
        fp = base / name
        if not fp.is_file():
            continue
        parsed = _load_env_file_vars(str(fp), redact=True)
        sensitive_keys = sorted(k for k in parsed if _should_strip_env_var(k, set()) or SECRET_KEY_RE.search(k))
        if parsed:
            warnings.append({
                "file": str(fp),
                "total_keys": len(parsed),
                "sensitive_or_connection_keys": sensitive_keys[:10],
                "note": "clean-run 已剥离父进程环境变量，但 dotenv/godotenv 等库仍可能主动读取磁盘 .env 文件。",
            })
    return warnings


def cmd_clean_run(
    command_argv: list[str],
    cwd: str | None = None,
    keep_vars: list[str] | None = None,
    strip_prefixes: list[str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """剥离 PG*/DATABASE_URL/KUBECONFIG/AWS_*/*_TEST_* 资源变量执行隔离本地命令，同时检测磁盘 .env 告警。"""
    if not command_argv:
        return 2, {"error": "no command provided after --"}
    keep_set = set(keep_vars or [])
    extra_pref = tuple(p for p in (strip_prefixes or []) if p)
    cleaned_env = {
        k: v for k, v in os.environ.items()
        if not _should_strip_env_var(k, keep_set, extra_pref)
    }
    stripped_keys = sorted(set(os.environ) - set(cleaned_env))
    cleaned_env["GOWORK"] = "off"
    disk_warnings = _scan_disk_dotenv_warnings(cwd)
    rc, out, err = _run_cmd(command_argv, cwd=cwd, env=cleaned_env, timeout=120)
    return rc, {
        "returncode": rc,
        "stripped_env_keys": stripped_keys,
        "disk_dotenv_warning": disk_warnings,
        "stdout": out,
        "stderr": err,
    }


# ---------------------------------------------------------------------------
# 5. Recipe Memory (Remember Verified Boot/Integration Workflows Forever)
# ---------------------------------------------------------------------------

def _load_all_recipes(state_dir: Path | None = None) -> list[dict[str, Any]]:
    sp = _state_paths(state_dir)
    out: list[dict[str, Any]] = []
    for p in (BUILTIN_RECIPES_PATH, sp["recipes"]):
        data = _read_json(p, [])
        if isinstance(data, list):
            out.extend(data)
    return out


def cmd_recipe_learn(
    recipe_id: str,
    title: str,
    env_name: str,
    tags: list[str],
    required_vars: list[str],
    command_str: str,
    notes: str = "",
    state_dir: Path | None = None,
) -> dict[str, Any]:
    sp = _state_paths(state_dir)
    existing = _read_json(sp["recipes"], [])
    entry = {
        "id": recipe_id,
        "title": title,
        "env": env_name,
        "tags": sorted({t.strip().lower() for t in tags if t.strip()}),
        "required_vars": [v.strip() for v in required_vars if v.strip()],
        "command": command_str,
        "notes": notes,
        "updated_at": _iso_utc(_utc_now()),
    }
    existing = [e for e in existing if e.get("id") != recipe_id]
    existing.append(entry)
    _write_json(sp["recipes"], existing)
    _append_receipt(sp["receipts"], "recipe_learn", {"id": recipe_id, "env": env_name})
    return {"saved_to": str(sp["recipes"]), "total_learned": len(existing), "entry": entry}


def cmd_recipe_search(query: str = "", env_name: str | None = None, state_dir: Path | None = None) -> dict[str, Any]:
    raw_tokens = [t for t in re.split(r"[\s,;/]+", query.lower()) if t]
    expanded_groups: list[set[str]] = []
    for tok in raw_tokens:
        grp = {tok}
        grp.update(RECIPE_SYNONYMS.get(tok, ()))
        expanded_groups.append(grp)

    matches = []
    for r in _load_all_recipes(state_dir):
        if env_name and r.get("env") not in (env_name, "*"):
            continue
        hay = " ".join([
            r.get("id", ""),
            r.get("title", ""),
            " ".join(r.get("tags") or []),
            " ".join(r.get("required_vars") or []),
            r.get("notes", ""),
            r.get("command", ""),
        ]).lower()
        score = sum(1 for grp in expanded_groups if any(alt in hay for alt in grp)) if expanded_groups else 1
        if score > 0:
            matches.append({**r, "score": score})
    matches.sort(key=lambda x: (-x["score"], x["id"]))
    return {"query": query, "count": len(matches), "recipes": matches[:10]}


# ---------------------------------------------------------------------------
# 6. Command Guard & Doctor / Install
# ---------------------------------------------------------------------------

def _split_shell_commands(command: str) -> list[list[str]]:
    """按引号外的 && / || / ; / | 切分真实可执行命令，避免切碎引号内 SQL（如 psql -c \"DROP TABLE x;\"）。"""
    chunks: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            buf.append(command[i : i + 2])
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
        elif not in_sq and not in_dq:
            if command[i : i + 2] in ("&&", "||"):
                chunks.append("".join(buf))
                buf.clear()
                i += 2
                continue
            if ch in (";", "|"):
                chunks.append("".join(buf))
                buf.clear()
                i += 1
                continue
            buf.append(ch)
        else:
            buf.append(ch)
        i += 1
    if buf:
        chunks.append("".join(buf))

    segments: list[list[str]] = []
    for part in chunks:
        s = part.strip()
        if not s:
            continue
        try:
            tokens = shlex.split(s, posix=True)
        except ValueError:
            tokens = s.split()
        if tokens:
            segments.append(tokens)
    return segments


def evaluate_guard_command(command: str, target_env: str = "dev", state_dir: Path | None = None) -> dict[str, Any]:
    """Fail-Closed 评估命令风险：支持词法避让 echo 引号、强优先校验 prod 租约、拦截 git force-push 及高危 SQL/Redis/kubectl。"""
    segments = _split_shell_commands(command)
    ask_hits: list[dict[str, Any]] = []

    for tokens in segments:
        prog = os.path.basename(tokens[0]).lower()
        # Strip benign printing commands so `echo "kubectl delete ..."` never causes false deny
        if prog in ("echo", "printf"):
            continue
        seg_joined = " ".join(tokens)

        # 1. Determine effective environment (flag -n prod / --namespace=prod upgrades target_env)
        eff_env = target_env
        if re.search(r"(?:^|\s)(?:-n\s*|--namespace(?:=|\s+))(prod|production|prd)\b", seg_joined):
            eff_env = "prod"

        # 2. Priority Fail-Closed: block ANY protected-env cluster/DB client call without active Lease FIRST (cannot be downgraded to ask)
        if eff_env in PROTECTED_ENV_NAMES and prog in ("kubectl", "helm", "argocd", "flux", "terraform", "psql"):
            lease_chk = cmd_lease_check(eff_env, state_dir=state_dir)
            if not lease_chk["authorized"]:
                return {
                    "decision": "deny",
                    "rule_id": "GUARD-PROD-NO-LEASE",
                    "reason": f"未检测到 `{eff_env}` 环境有效 Scoped Lease，拒绝执行远程环境命令 `{prog}`。请先申请限时授权 (`feb lease grant --env {eff_env} ...`)。",
                }

        # 3. Git force push guard
        if prog == "git" and len(tokens) >= 2 and tokens[1] == "push":
            if any(t == "-f" or t == "--force" for t in tokens[2:]):
                return {
                    "decision": "deny",
                    "rule_id": "GUARD-GIT-FORCE-PUSH",
                    "reason": "禁止执行 `git push --force / -f` 强推覆盖远端历史（如确需同步改用 `--force-with-lease`）。",
                }
            if any(t == "--force-with-lease" for t in tokens[2:]):
                ask_hits.append({"decision": "ask", "rule_id": "GUARD-GIT-FORCE-WITH-LEASE", "reason": "检测到 `git push --force-with-lease`，请确认仅作用于个人特性分支。"})

        # 4. Evaluate rule patterns against actual executable segment tokens
        for rule in GUARD_PATTERNS:
            if rule["pattern"].search(seg_joined):
                if rule["decision"] == "deny":
                    return {"decision": "deny", "rule_id": rule["id"], "reason": rule["reason"]}
                ask_hits.append({"decision": rule["decision"], "rule_id": rule["id"], "reason": rule["reason"]})

    if ask_hits:
        return ask_hits[0]
    return {"decision": "allow", "rule_id": None, "reason": "ok"}


def _discover_trilogy_skills() -> dict[str, dict[str, Any]]:
    """探测本机安装的 Fireworks 三件套兄弟工具 (fbk / feb / fbd) 路径、版本与无 PATH 自足命令。"""
    specs = (
        ("fbk", "fireworks-branch-killer", "scripts/fbk.py", ("bin/fbk.js", "bin/fbk")),
        ("feb", "fireworks-env-bridge", "scripts/feb.py", ("bin/feb",)),
        ("fbd", "fireworks-bug-digger", "scripts/fbd.py", ("bin/fbd",)),
    )
    search_bases = [
        SKILL_ROOT.parent,
        Path.home() / ".agents" / "skills",
        Path.home() / ".claude" / "skills",
        Path.home() / ".codex" / "skills",
    ]
    out: dict[str, dict[str, Any]] = {}
    for short, pkg_name, rel_script, rel_bins in specs:
        found_dir: Path | None = None
        for base in search_bases:
            cand = base / pkg_name
            if (cand / rel_script).is_file() or any((cand / rb).exists() for rb in rel_bins):
                found_dir = cand
                break
        ver = None
        if found_dir and (found_dir / "package.json").is_file():
            try:
                ver = json.loads((found_dir / "package.json").read_text(encoding="utf-8")).get("version")
            except (OSError, json.JSONDecodeError):
                pass
        script_p = (found_dir / rel_script) if (found_dir and (found_dir / rel_script).is_file()) else None
        bin_p = next(((found_dir / rb) for rb in rel_bins if found_dir and (found_dir / rb).exists()), None)
        which_p = shutil.which(short)
        resolved_bin = which_p or (str(bin_p) if bin_p else None)
        cmd_str = resolved_bin or (f"python3 {shlex.quote(str(script_p))}" if script_p else short)
        out[short] = {
            "installed": bool(found_dir or which_p),
            "version": ver,
            "skill_dir": str(found_dir) if found_dir else None,
            "script": str(script_p) if script_p else None,
            "bin": resolved_bin,
            "cmd": cmd_str,
        }
    return out


def cmd_doctor(repo: str | None = None, state_dir: Path | None = None) -> dict[str, Any]:
    sp = _state_paths(state_dir)
    tools = ("git", "kubectl", "openssl", "go", "node", "python3", "direnv", "sops", "op", "devbox", "docker")
    ledger = _read_json(sp["ledger"], {"environments": {}})
    audit = cmd_audit_verify(state_dir)
    rep: dict[str, Any] = {
        "version": VERSION,
        "skill_root": str(SKILL_ROOT),
        "state_dir": str(sp["base"]),
        "tools_available": {t: shutil.which(t) is not None for t in tools},
        "ledger_environments": list((ledger.get("environments") or {}).keys()),
        "recipes_total": len(_load_all_recipes(state_dir)),
        "audit_chain": audit,
        "trilogy_synergy": _discover_trilogy_skills(),
    }
    if repo and os.path.isdir(repo):
        rep["has_env_contract"] = (Path(repo) / "env.contract.json").exists()
        rep["has_envrc"] = (Path(repo) / ".envrc").exists()
        rep["has_go_work"] = any((p / "go.work").exists() for p in (Path(repo).resolve(), Path(repo).resolve().parent))
    return rep


def cmd_trilogy(repo: str = ".", target_env: str = "dev", state_dir: Path | None = None) -> dict[str, Any]:
    """三件套一站式只读协同体检与调度建议（fbk 工作区卫生 + feb 环境门禁/隔离 + fbd 技术栈诊断就绪）。"""
    repo_abs = os.path.abspath(repo)
    trilogy = _discover_trilogy_skills()
    preflight = cmd_preflight(repo_abs, target_env=target_env, state_dir=state_dir)

    git_wt_paths: list[str] = []
    is_linked_wt = os.path.isfile(os.path.join(repo_abs, ".git"))
    if os.path.exists(os.path.join(repo_abs, ".git")):
        rc_wt, wt_out, _ = _run_cmd(["git", "-C", repo_abs, "worktree", "list", "--porcelain"], timeout=5)
        if rc_wt == 0:
            git_wt_paths = [os.path.realpath(ln[9:].strip()) for ln in wt_out.splitlines() if ln.startswith("worktree ")]
    primary_repo = git_wt_paths[0] if git_wt_paths else os.path.realpath(repo_abs)

    # 1. fbk read-only workspace snapshot (scan parent if sibling worktrees exist outside repo_abs)
    fbk_summary: dict[str, Any] = {
        "available": trilogy["fbk"]["installed"],
        "is_linked_worktree": is_linked_wt,
        "git_worktrees_count": len(git_wt_paths),
    }
    scan_root = repo_abs
    if len(git_wt_paths) > 1:
        try:
            common = os.path.commonpath(git_wt_paths)
            if common and len(Path(common).parts) > 2:
                scan_root = common
        except ValueError:
            scan_root = str(Path(repo_abs).parent)
    fbk_script = trilogy["fbk"].get("script")
    if fbk_script and os.path.isfile(fbk_script):
        rc, out, err = _run_cmd(
            [sys.executable, fbk_script, "scan", "--root", scan_root, "--fast", "--no-size", "--format", "json"],
            timeout=10,
        )
        if rc == 0 and out.strip():
            try:
                sc = json.loads(out)
                all_wts = sc.get("worktrees") or []
                git_wt_set = set(git_wt_paths)
                wts = [
                    w for w in all_wts
                    if (os.path.realpath(str(w.get("repo") or "")) == primary_repo)
                    or (os.path.realpath(str(w.get("path") or "")) in git_wt_set)
                ] if git_wt_paths else all_wts
                t0_cleanable = sum(1 for w in wts if w.get("tier") == 0)
                broken = sum(1 for w in wts if w.get("kind") == "broken_worktree")
                fbk_summary.update({
                    "scan_root": scan_root,
                    "worktrees_total": len(wts),
                    "tier0_cleanable": t0_cleanable,
                    "broken_worktrees": broken,
                })
            except json.JSONDecodeError:
                fbk_summary["raw_ok"] = True
        else:
            fbk_summary["scan_error"] = (err or out).strip()[:160]

    # 2. fbd read-only tech stack & readiness snapshot
    fbd_summary: dict[str, Any] = {"available": trilogy["fbd"]["installed"]}
    fbd_script = trilogy["fbd"].get("script")
    if fbd_script and os.path.isfile(fbd_script):
        rc, out, _ = _run_cmd([sys.executable, fbd_script, "doctor", "--repo", repo_abs], timeout=8)
        if rc == 0 and out.strip():
            try:
                fdoc = json.loads(out)
                fbd_summary.update({
                    "version": fdoc.get("version"),
                    "languages": (fdoc.get("repo_tech") or {}).get("languages", []),
                    "git_dirty_files": fdoc.get("git_dirty_files"),
                    "needs_gowork_off": fdoc.get("needs_gowork_off"),
                })
            except json.JSONDecodeError:
                pass

    # 3. Synthesize self-contained ordered end-to-end trilogy action pipeline
    feb_cmd = trilogy["feb"]["cmd"]
    fbd_cmd = trilogy["fbd"]["cmd"]
    fbk_cmd = trilogy["fbk"]["cmd"]
    pipeline: list[str] = []
    if fbk_summary.get("tier0_cleanable", 0) > 0 or fbk_summary.get("broken_worktrees", 0) > 0:
        pipeline.append(f"{fbk_cmd} clean --root {shlex.quote(scan_root)} --tier 0 --apply")
    if not preflight["ready"]:
        pipeline.append(f"{feb_cmd} lease grant --env {target_env} --scope read:pods,read:logs --ttl 4h  # preflight blockers: {', '.join(preflight['blockers'])}")
    pipeline.append(f"{feb_cmd} hydrate --env {target_env} --repo {shlex.quote(repo_abs)} --out /tmp/feb-{target_env}.sh")
    pipeline.append(f"{feb_cmd} clean-run --cwd {shlex.quote(repo_abs)} -- go test ./...")
    pipeline.append(f"{fbd_cmd} triage --repo {shlex.quote(repo_abs)} --status 503 --json  # if bugs occur")
    if is_linked_wt:
        pipeline.append(f"{fbk_cmd} close --worktree {shlex.quote(repo_abs)} --apply  # when feature PR merges")
    else:
        pipeline.append(f"{fbk_cmd} slim --root {shlex.quote(scan_root)} --apply  # reclaim idle caches without touching primary repo")

    return {
        "repo": repo_abs,
        "target_env": target_env,
        "trilogy_installed": {k: v["installed"] for k, v in trilogy.items()},
        "trilogy_versions": {k: v["version"] for k, v in trilogy.items()},
        "fbk_workspace": fbk_summary,
        "feb_preflight": preflight,
        "fbd_diagnostics": fbd_summary,
        "recommended_pipeline": pipeline,
    }


def cmd_install(targets: list[str] | None = None, apply: bool = False, link_bin: bool = False) -> dict[str, Any]:
    default_targets: list[str] = [str(Path.home() / ".agents" / "skills" / "fireworks-env-bridge")]
    for hdir in (Path.home() / ".claude", Path.home() / ".codex"):
        if hdir.exists():
            default_targets.append(str(hdir / "skills" / "fireworks-env-bridge"))
    cwd_agents = Path.cwd() / ".agents" / "skills"
    if cwd_agents.parent.exists():
        default_targets.append(str(cwd_agents / "fireworks-env-bridge"))
    dests = targets or default_targets
    src = SKILL_ROOT.resolve()
    results = []

    def _ignore(_d: str, names: list[str]) -> list[str]:
        return [n for n in names if n in ("__pycache__", ".DS_Store", ".pytest_cache") or n.endswith(".pyc")]

    for raw in dests:
        dst = Path(raw).expanduser().resolve()
        if dst == src:
            results.append({"target": str(dst), "status": "skipped_self"})
        elif not apply:
            results.append({"target": str(dst), "status": "would_sync"})
        else:
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst, ignore=_ignore)
            results.append({"target": str(dst), "status": "synced"})

    bin_link_status = None
    if link_bin:
        local_bin = Path.home() / ".local" / "bin" / "feb"
        src_bin = src / "bin" / "feb"
        if not apply:
            bin_link_status = {"target": str(local_bin), "status": "would_symlink", "source": str(src_bin)}
        else:
            local_bin.parent.mkdir(parents=True, exist_ok=True)
            if local_bin.exists() or local_bin.is_symlink():
                local_bin.unlink()
            local_bin.symlink_to(src_bin)
            bin_link_status = {"target": str(local_bin), "status": "symlinked", "source": str(src_bin)}
    return {"source": str(src), "apply": apply, "results": results, "bin_link": bin_link_status}


def cmd_hook_config(harness: str = "all", out_file: str | None = None, trilogy: bool = True) -> dict[str, Any]:
    """生成对齐各 Harness 真实 schema 的 Hook 配置（开启 trilogy 时联合挂载 fbk + feb 守卫）。"""
    trilogy_skills = _discover_trilogy_skills()
    feb_hook = str((Path(__file__).resolve().parent / "hook_adapter.py"))
    fbk_dir = trilogy_skills["fbk"].get("skill_dir")
    fbk_hook = str(Path(fbk_dir) / "scripts" / "hook_adapter.py") if fbk_dir else "$HOME/.agents/skills/fireworks-branch-killer/scripts/hook_adapter.py"

    ss_claude = [{"type": "command", "command": f"python3 {shlex.quote(feb_hook)} --event SessionStart --harness claude-code"}]
    pre_claude = [{"type": "command", "command": f"python3 {shlex.quote(feb_hook)} --event PreToolUse --harness claude-code"}]
    if trilogy:
        ss_claude.insert(0, {"type": "command", "command": f"python3 {shlex.quote(fbk_hook)} --event SessionStart --harness claude-code"})
        pre_claude.insert(0, {"type": "command", "command": f"python3 {shlex.quote(fbk_hook)} --event PreToolUse --harness claude-code"})

    claude_hooks = {
        "hooks": {
            "SessionStart": [{"hooks": ss_claude}],
            "PreToolUse": [{"matcher": "Bash|Shell", "hooks": pre_claude}],
        }
    }

    agy_hooks: dict[str, Any] = {
        "fireworks-env-bridge": {
            "enabled": True,
            "SessionStart": [{"type": "command", "command": f"python3 {shlex.quote(feb_hook)} --event SessionStart --harness agy", "timeout": 5}],
            "PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": f"python3 {shlex.quote(feb_hook)} --event PreToolUse --harness agy", "timeout": 5}]}],
        }
    }
    if trilogy:
        agy_hooks["fireworks-branch-killer"] = {
            "enabled": True,
            "SessionStart": [{"type": "command", "command": f"python3 {shlex.quote(fbk_hook)} --event SessionStart --harness agy", "timeout": 5}],
            "PreToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": f"python3 {shlex.quote(fbk_hook)} --event PreToolUse --harness agy", "timeout": 5}]}],
        }

    codex_hooks = {
        "hooks": {
            "SessionStart": (
                [
                    {"type": "command", "command": f"python3 {shlex.quote(fbk_hook)} --event SessionStart --harness codex"},
                    {"type": "command", "command": f"python3 {shlex.quote(feb_hook)} --event SessionStart --harness codex"},
                ] if trilogy else [{"type": "command", "command": f"python3 {shlex.quote(feb_hook)} --event SessionStart --harness codex"}]
            ),
            "PreToolUse": [{"type": "command", "command": f"python3 {shlex.quote(feb_hook)} --event PreToolUse --harness codex"}],
        }
    }

    generic_hooks = {
        "SessionStart": (
            f"python3 {shlex.quote(fbk_hook)} --event SessionStart --harness plain && python3 {shlex.quote(feb_hook)} --event SessionStart --harness plain"
            if trilogy else f"python3 {shlex.quote(feb_hook)} --event SessionStart --harness plain"
        ),
        "PreToolUse": f"python3 {shlex.quote(feb_hook)} --event PreToolUse --harness plain",
    }
    if harness in ("claude", "claude-code"):
        config_obj: dict[str, Any] = claude_hooks
    elif harness == "agy":
        config_obj = agy_hooks
    elif harness == "codex":
        config_obj = codex_hooks
    elif harness in ("generic", "plain"):
        config_obj = generic_hooks
    else:
        config_obj = {
            "claude_settings_json": claude_hooks,
            "agy_hooks_json": agy_hooks,
            "codex_hooks_json": codex_hooks,
            "generic_shell_hooks": generic_hooks,
        }

    if out_file:
        _write_json(Path(out_file), config_obj)
    return {"harness": harness, "trilogy": trilogy, "written_to": out_file, "config": config_obj}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="feb", description=f"Fireworks Env Bridge v{VERSION} — 跨环境 Gap 消除与免重复授权桥接引擎")
    sub = ap.add_subparsers(dest="cmd", required=True)

    # ledger
    p_lg = sub.add_parser("ledger", help="读写结构化非密环境账本")
    lg_sub = p_lg.add_subparsers(dest="sub", required=True)
    p_lrec = lg_sub.add_parser("record")
    p_lrec.add_argument("--env", required=True)
    p_lrec.add_argument("--cluster-server", default="")
    p_lrec.add_argument("--cluster-uid", default="")
    p_lrec.add_argument("--namespace", default="")
    p_lrec.add_argument("--namespace-uid", default="")
    p_lrec.add_argument("--kubeconfig", default="")
    p_lrec.add_argument("--ca-cert", default="")
    p_lrec.add_argument("--ca-sha256", default="")
    p_lrec.add_argument("--registry", default="")
    p_lrec.add_argument("--migration-head", default="")
    p_lrec.add_argument("--image-digest", default="")
    p_lrec.add_argument("--git-commit", default="")
    p_lrec.add_argument("--notes", default="")
    p_lrec.add_argument("--repo", default="", help="用于解析 HEAD/branch 为真实 short SHA")
    p_lrec.add_argument("--from-k8s-baseline", default="", help="可选：从 `fbd k8s-baseline` 输出文件或 `-`（stdin）自动导入 namespace/commit/digest")
    p_lsh = lg_sub.add_parser("show")
    p_lsh.add_argument("--env")

    # lease
    p_ls = sub.add_parser("lease", help="签发/核验/吊销限时限域授权租约")
    ls_sub = p_ls.add_subparsers(dest="sub", required=True)
    p_lgr = ls_sub.add_parser("grant")
    p_lgr.add_argument("--env", required=True)
    p_lgr.add_argument("--scope", required=True, help="逗号分隔权限域，如 read:pods,read:logs")
    p_lgr.add_argument("--ttl", default="4h")
    p_lgr.add_argument("--granted-by", default="human-operator")
    p_lgr.add_argument("--reason", default="")
    p_lgr.add_argument("--cluster-pin", default="")
    p_lck = ls_sub.add_parser("check")
    p_lck.add_argument("--env", required=True)
    p_lck.add_argument("--scope")
    p_lrv = ls_sub.add_parser("revoke")
    p_lrv.add_argument("--env")
    p_lrv.add_argument("--id")
    ls_sub.add_parser("audit-verify")

    # preflight & parity
    p_pf = sub.add_parser("preflight", help="执行/申请授权前 1 秒只读前提条件自检")
    p_pf.add_argument("--repo", required=True)
    p_pf.add_argument("--env", default="dev")
    p_pf.add_argument("--scope")

    p_pa = sub.add_parser("parity", help="基于 env.contract.json 扫描本地 vs 远端配置/编码/迁移/代码漂移")
    p_pa.add_argument("--repo", required=True)
    p_pa.add_argument("--contract")
    p_pa.add_argument("--env", default="dev")
    p_pa.add_argument("--runtime-env-file")
    p_pa.add_argument("--from-k8s-pod", help="可选：直接读取离线 kubectl get pods -o json，在内存核对变量与 base64 层数（零落盘）")
    p_pa.add_argument("--allow-unknown", action="store_true", help="未提供运行态快照时也返回 exit 0（默认返回 exit 4 防空证据假 PASS）")

    p_ct = sub.add_parser("contract", help="生成或管理声明式 env.contract.json 契约")
    ct_sub = p_ct.add_subparsers(dest="sub", required=True)
    p_cti = ct_sub.add_parser("init")
    p_cti.add_argument("--repo", default=".", help="目标仓库路径（默认当前目录）")
    p_cti.add_argument("--out", help="可选：写入路径（默认仅 JSON 预览）")
    p_cti.add_argument("--include-docs", action="store_true", help="是否也扫描 docs / tools / scripts 目录")

    # hydrate & clean-run
    p_hy = sub.add_parser("hydrate", help="生成含集群指纹断言与强制 -n 包装器的安全 Env 脚本")
    p_hy.add_argument("--env", required=True)
    p_hy.add_argument("--repo")
    p_hy.add_argument("--out")

    p_cr = sub.add_parser("clean-run", help="剥离 PG*/KUBECONFIG/DATABASE_URL/AWS_*/*_TEST_* 资源变量执行隔离本地命令")
    p_cr.add_argument("--cwd")
    p_cr.add_argument("--keep", default="", help="可选：逗号分隔白名单保留变量")
    p_cr.add_argument("--strip-prefix", default="", help="可选：逗号分隔额外需要强制剥离的变量前缀")
    p_cr.add_argument("rest", nargs=argparse.REMAINDER)

    # recipe
    p_rc = sub.add_parser("recipe", help="固化与检索已验证的跨环境运行/联调/排坑配方")
    rc_sub = p_rc.add_subparsers(dest="sub", required=True)
    p_rl = rc_sub.add_parser("learn")
    p_rl.add_argument("--id", required=True)
    p_rl.add_argument("--title", required=True)
    p_rl.add_argument("--env", default="*")
    p_rl.add_argument("--tags", required=True)
    p_rl.add_argument("--vars", default="")
    p_rl.add_argument("--command", required=True)
    p_rl.add_argument("--notes", default="")
    p_rs = rc_sub.add_parser("search")
    p_rs.add_argument("--query", default="")
    p_rs.add_argument("--env")

    # guard, doctor, install, version
    p_gd = sub.add_parser("guard", help="评估命令行是否存在裸 kubectl / 越界 / 破坏性操作风险")
    p_gd.add_argument("--command", required=True)
    p_gd.add_argument("--env", default="dev")

    p_dc = sub.add_parser("doctor", help="工具链与账本/审计完整性体检")
    p_dc.add_argument("--repo")

    p_in = sub.add_parser("install", help="跨 Harness 安装同步（默认预览）")
    p_in.add_argument("--target", action="append", default=[])
    p_in.add_argument("--apply", action="store_true")
    p_in.add_argument("--link-bin", action="store_true", help="将 bin/feb 软链到 ~/.local/bin/feb")

    p_hc = sub.add_parser("hook-config", help="生成 SessionStart + PreToolUse Hook 配置片段（默认联合 fbk + feb 三件套守卫）")
    p_hc.add_argument("--harness", default="all", choices=["all", "claude", "claude-code", "agy", "codex", "generic", "plain"])
    p_hc.add_argument("--out", help="可选：输出写入路径")
    hc_grp = p_hc.add_mutually_exclusive_group()
    hc_grp.add_argument("--trilogy", dest="trilogy", action="store_true", help="显式开启联合 fbk + feb 三件套 Hook（默认开启）")
    hc_grp.add_argument("--no-trilogy", dest="trilogy", action="store_false", help="仅生成 feb 自身 Hook，不合并 fbk")
    p_hc.set_defaults(trilogy=True)

    p_tr = sub.add_parser("trilogy", help="三件套一站式只读协同体检（fbk 工作区 + feb 环境门禁 + fbd 诊断就绪）")
    p_tr.add_argument("--repo", default=".")
    p_tr.add_argument("--env", default="dev")

    sub.add_parser("version", help="输出 feb 版本")

    args = ap.parse_args(argv)
    if args.cmd == "ledger":
        if args.sub == "record":
            print(json.dumps(cmd_ledger_record(
                args.env, args.cluster_server, args.cluster_uid, args.namespace, args.namespace_uid,
                args.kubeconfig, args.ca_cert, args.ca_sha256, args.registry, args.migration_head,
                args.image_digest, args.git_commit, args.notes, repo=args.repo,
                from_k8s_baseline=args.from_k8s_baseline,
            ), ensure_ascii=False, indent=2))
        else:
            print(json.dumps(cmd_ledger_show(args.env), ensure_ascii=False, indent=2))
    elif args.cmd == "lease":
        if args.sub == "grant":
            scopes = [s.strip() for s in args.scope.split(",") if s.strip()]
            print(json.dumps(cmd_lease_grant(args.env, scopes, args.ttl, args.granted_by, args.reason, args.cluster_pin), ensure_ascii=False, indent=2))
        elif args.sub == "check":
            print(json.dumps(cmd_lease_check(args.env, args.scope), ensure_ascii=False, indent=2))
        elif args.sub == "revoke":
            print(json.dumps(cmd_lease_revoke(args.env, args.id), ensure_ascii=False, indent=2))
        else:
            print(json.dumps(cmd_audit_verify(), ensure_ascii=False, indent=2))
    elif args.cmd == "preflight":
        res = cmd_preflight(args.repo, args.env, args.scope)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["ready"] else 3
    elif args.cmd == "parity":
        res = cmd_parity(args.repo, args.contract, args.env, args.runtime_env_file, from_k8s_pod=args.from_k8s_pod)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        if res["status"] == "GAP":
            return 2
        if res["status"] == "UNKNOWN" and not args.allow_unknown:
            return 4
        return 0
    elif args.cmd == "contract":
        print(json.dumps(cmd_contract_init(args.repo, args.out, include_docs=args.include_docs), ensure_ascii=False, indent=2))
    elif args.cmd == "hydrate":
        print(json.dumps(cmd_hydrate(args.env, args.repo, args.out), ensure_ascii=False, indent=2))
    elif args.cmd == "clean-run":
        cmd_list = args.rest[1:] if args.rest and args.rest[0] == "--" else args.rest
        keeps = [k.strip() for k in args.keep.split(",") if k.strip()]
        extra_strips = [p.strip() for p in args.strip_prefix.split(",") if p.strip()]
        rc, res = cmd_clean_run(cmd_list, cwd=args.cwd, keep_vars=keeps, strip_prefixes=extra_strips)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return rc
    elif args.cmd == "recipe":
        if args.sub == "learn":
            tags = [t.strip() for t in args.tags.split(",") if t.strip()]
            rvs = [v.strip() for v in args.vars.split(",") if v.strip()]
            print(json.dumps(cmd_recipe_learn(args.id, args.title, args.env, tags, rvs, args.command, args.notes), ensure_ascii=False, indent=2))
        else:
            print(json.dumps(cmd_recipe_search(args.query, args.env), ensure_ascii=False, indent=2))
    elif args.cmd == "guard":
        res = evaluate_guard_command(args.command, args.env)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 2 if res["decision"] == "deny" else 0
    elif args.cmd == "doctor":
        print(json.dumps(cmd_doctor(args.repo), ensure_ascii=False, indent=2))
    elif args.cmd == "install":
        print(json.dumps(cmd_install(args.target or None, apply=args.apply, link_bin=args.link_bin), ensure_ascii=False, indent=2))
    elif args.cmd == "hook-config":
        print(json.dumps(cmd_hook_config(args.harness, args.out, trilogy=args.trilogy), ensure_ascii=False, indent=2))
    elif args.cmd == "trilogy":
        print(json.dumps(cmd_trilogy(args.repo, args.env), ensure_ascii=False, indent=2))
    elif args.cmd == "version":
        print(json.dumps({"name": "fireworks-env-bridge", "cli": "feb", "version": VERSION}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
