#!/usr/bin/env python3
"""Write meta/scope_provenance.json: which scope authority this run decided with, and how old it is.

The authority carries `records_ref` (the bounty-targets commit its records were read at) and
`built_on`, and until 2026-12-15 nothing read either of them. The run gate decides live traffic with
this file, so the age of the copy is a fact the operator surface has to show: a copy built before a
programme's scope narrowed still allows the hosts that were removed from it.

Usage:
  python3 scripts/scope_provenance.py --results results/<TIMESTAMP> \
      --dir "$BB_SCOPE_DATA" --source clone|secret-copy

Prints one line, `source=... records_ref=... built_on=... age_days=... patterns=...`, which the
provision step puts in its phase statement. Exit 1 when the authority is missing or unreadable.
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

AUTHORITY = "authoritative_scope.yaml"


def field(text: str, name: str) -> str:
    m = re.search(r"^\s*%s:\s*['\"]?([^'\"\n]*)" % re.escape(name), text, re.M)
    return m.group(1).strip() if m else ""


def provenance(scope_dir: Path, source: str) -> dict:
    path = scope_dir / AUTHORITY
    if not path.is_file():
        raise FileNotFoundError(f"no {AUTHORITY} in {scope_dir}")
    text = path.read_text(encoding="utf-8", errors="replace")
    built_on = field(text, "built_on")
    age_days = None
    try:
        age_days = (datetime.date.today() - datetime.date.fromisoformat(built_on)).days
    except ValueError:
        pass
    import hashlib
    return {
        "source": source,
        "records_ref": field(text, "records_ref"),
        "built_on": built_on,
        "age_days": age_days,
        "patterns": len(re.findall(r"pattern:", text)),
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "dir": str(scope_dir),
    }


def statement(doc: dict) -> str:
    return ("source=%s records_ref=%s built_on=%s age_days=%s patterns=%d"
            % (doc["source"], doc["records_ref"] or "absent", doc["built_on"] or "absent",
               "unknown" if doc["age_days"] is None else doc["age_days"], doc["patterns"]))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--source", default="secret-copy", choices=["clone", "secret-copy"])
    a = ap.parse_args(argv)
    try:
        doc = provenance(Path(a.dir), a.source)
    except FileNotFoundError as ex:
        print(f"scope provenance: {ex}")
        return 1
    meta = Path(a.results) / "meta"
    meta.mkdir(parents=True, exist_ok=True)
    (meta / "scope_provenance.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(statement(doc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
