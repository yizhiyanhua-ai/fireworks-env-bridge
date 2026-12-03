#!/usr/bin/env python3
"""Verify and sync the nested skills/fireworks-env-bridge mirror for npx skills CLI."""

from __future__ import annotations

import argparse
import filecmp
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NESTED = ROOT / "skills" / "fireworks-env-bridge"

PACKAGED_ITEMS = [
    "SKILL.md",
    "README.md",
    "README.zh.md",
    "LICENSE",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "config.example.json",
    "env.contract.example.json",
    "agents",
    "assets",
    "bin",
    "references",
    "scripts",
    "tests",
]

IGNORE_NAMES = {"__pycache__", ".DS_Store", ".pytest_cache"}


def _iter_files(base: Path, rel_root: Path) -> dict[str, Path]:
    out: dict[str, Path] = {}
    if not base.exists():
        return out
    if base.is_file():
        out[str(base.relative_to(rel_root))] = base
        return out
    for p in sorted(base.rglob("*")):
        if any(part in IGNORE_NAMES for part in p.parts) or p.suffix == ".pyc":
            continue
        if p.is_file():
            out[str(p.relative_to(rel_root))] = p
    return out


def sync() -> None:
    NESTED.mkdir(parents=True, exist_ok=True)
    for name in PACKAGED_ITEMS:
        src = ROOT / name
        dst = NESTED / name
        if dst.is_dir():
            shutil.rmtree(dst)
        elif dst.exists():
            dst.unlink()
        if src.is_dir():
            shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".DS_Store", ".pytest_cache"))
        elif src.is_file():
            shutil.copy2(src, dst)
    print(f"Synced nested skill mirror -> {NESTED}")


def check() -> int:
    if not NESTED.is_dir():
        print(f"ERROR: missing nested mirror {NESTED}")
        return 1
    diffs = []
    for name in PACKAGED_ITEMS:
        src_map = _iter_files(ROOT / name, ROOT)
        dst_map = _iter_files(NESTED / name, NESTED)
        if set(src_map) != set(dst_map):
            missing = set(src_map) - set(dst_map)
            extra = set(dst_map) - set(src_map)
            diffs.append(f"Mismatch in {name}: missing={sorted(missing)}, extra={sorted(extra)}")
            continue
        for rel, sp in src_map.items():
            if not filecmp.cmp(sp, dst_map[rel], shallow=False):
                diffs.append(f"Content differs: {rel}")
    if diffs:
        for d in diffs:
            print("ERROR:", d)
        return 1
    print("OK: skills/fireworks-env-bridge mirror matches root package cleanly.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sync", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    if args.sync:
        sync()
        return check()
    return check()


if __name__ == "__main__":
    raise SystemExit(main())
