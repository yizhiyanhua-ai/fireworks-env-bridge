#!/usr/bin/env python3
"""Universal SessionStart + PreToolUse hook adapter for fireworks-env-bridge (feb)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
import feb  # noqa: E402


def _read_stdin_json() -> dict:
    try:
        raw = sys.stdin.read().strip()
        return json.loads(raw) if raw else {}
    except Exception:
        return {}


def main() -> int:
    ap = argparse.ArgumentParser(description="feb universal harness hook adapter")
    ap.add_argument("--event", default="SessionStart", choices=["SessionStart", "PreToolUse"])
    ap.add_argument("--harness", default="claude-code", choices=["agy", "claude", "claude-code", "codex", "plain", "generic"])
    args = ap.parse_args()

    payload = _read_stdin_json()
    repo = os.getcwd()

    if args.event == "SessionStart":
        doc = feb.cmd_doctor(repo)
        trilogy_ok = [k for k, v in (doc.get("trilogy_synergy") or {}).items() if v.get("installed")]
        msg_parts = [f"[feb v{feb.VERSION}] trilogy={','.join(trilogy_ok) or 'feb'} recipes={doc['recipes_total']}"]
        if doc.get("ledger_environments"):
            msg_parts.append("ledger_envs=" + ",".join(doc["ledger_environments"]))
        if doc.get("has_env_contract"):
            msg_parts.append("env.contract.json detected (run `feb parity --repo .` before remote deploy)")
        if doc.get("has_go_work"):
            msg_parts.append("go.work detected (prefer `feb clean-run -- go test ...`)")
        summary = " | ".join(msg_parts)
        if args.harness == "agy":
            print(json.dumps({"injectSteps": [summary]}, ensure_ascii=False))
        elif args.harness in ("codex", "plain", "generic"):
            print(summary)
        else:
            print(json.dumps({
                "hookSpecificOutput": {
                    "hookEventName": "SessionStart",
                    "additionalContext": summary,
                }
            }, ensure_ascii=False))
        return 0

    # PreToolUse guardrail on Bash/Shell tool calls
    tool_input = payload.get("tool_input") or payload.get("input") or {}
    cmd_str = str(tool_input.get("command") or tool_input.get("CommandLine") or "")
    if not cmd_str:
        return 0

    target_env = os.environ.get("FEB_ACTIVE_ENV", "dev")
    res = feb.evaluate_guard_command(cmd_str, target_env=target_env)
    if res["decision"] in ("deny", "ask"):
        reason = f"[{res['rule_id']}] {res['reason']}"
        if args.harness == "agy":
            print(json.dumps({"decision": res["decision"], "reason": reason}, ensure_ascii=False))
        elif args.harness in ("codex", "plain", "generic"):
            print(f"{res['decision'].upper()}: {reason}", file=sys.stderr if res["decision"] == "deny" else sys.stdout)
            return 2 if res["decision"] == "deny" else 0
        else:
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": res["decision"],
                    "permissionDecisionReason": reason,
                }
            }
            print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
