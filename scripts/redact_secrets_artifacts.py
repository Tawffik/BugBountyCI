#!/usr/bin/env python3
"""Redact raw secret-looking values in results tree before artifact upload (P0).

Writes fingerprints / redacted forms; never leaves full AKIA/JWT/sk- in uploaded files.
"""
from __future__ import annotations

import argparse
import hashlib
import re
from pathlib import Path

PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{20,}"), "AIza"),
    (re.compile(r"sk-[A-Za-z0-9]{20,}"), "sk"),
    (re.compile(r"sk_live_[A-Za-z0-9]{10,}"), "sk_live"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "ghp"),
    (re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "jwt"),
    (re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*['\"]?[^\s'\"]{8,}"), "kv"),
]


def redact_line(line: str) -> str:
    out = line
    for rx, kind in PATTERNS:
        def repl(m, k=kind):
            raw = m.group(0)
            fp = hashlib.sha256(raw.encode()).hexdigest()[:12]
            return f"[{k}_REDACTED:{fp}]"
        out = rx.sub(repl, out)
    return out


def process_file(path: Path) -> int:
    if not path.is_file() or path.stat().st_size == 0:
        return 0
    text = path.read_text(errors="replace")
    new = "\n".join(redact_line(L) for L in text.splitlines())
    if text.endswith("\n"):
        new += "\n"
    if new != text:
        path.write_text(new, encoding="utf-8")
        return 1
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    args = ap.parse_args()
    rd = Path(args.results_dir)
    targets = [
        rd / "source_maps" / "secrets.txt",
        rd / "js" / "secrets.txt",
        rd / "js" / "secrets_high.txt",
        rd / "js" / "secrets_low.txt",
        rd / "js_deep" / "secretfinder_secrets.txt",
        rd / "files" / "sensitive.txt",
    ]
    # also any secrets*.txt under results
    for p in rd.rglob("*secret*"):
        if p.is_file() and p.suffix in (".txt", ".jsonl", ".log"):
            targets.append(p)
    changed = 0
    seen = set()
    for p in targets:
        try:
            rp = p.resolve()
        except Exception:
            continue
        if rp in seen:
            continue
        seen.add(rp)
        try:
            if str(rd.resolve()) not in str(rp):
                continue
        except Exception:
            continue
        changed += process_file(p)
    print(f"redacted_files={changed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
