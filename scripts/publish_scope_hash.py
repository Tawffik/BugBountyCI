#!/usr/bin/env python3
"""Publish the sha256 of the generated scope authority, keyed by the commit that produced it.

Why this exists: the authority is data, and every reader gets it as a COPY - a base64 secret decoded
into BB_SCOPE_DATA at run time, a vendored pin inside another repository. A copy that checks itself
proves nothing: a tampered copy with a refreshed hash is indistinguishable from a legitimate refresh.
So the producer publishes the hash it built, in a place a reader can fetch without credentials, and
every reader compares its copy against that number instead of against itself.

  python3 scripts/publish_scope_hash.py --dir ../scope-data --out scope/PUBLISHED_SCOPE.json
  python3 scripts/publish_scope_hash.py --dir ../scope-data --out ... --check   # exit 1 on drift

The output is rewritten only when one of the four facts changes, so a scheduled run that finds
nothing new commits nothing:

  {"schema": "bugbountyci.scope_authority_pin.v1", "sha256": ..., "records_ref": ...,
   "built_on": ..., "scope_data_commit": ..., "published_at": ..., "producer": "BugBountyCI"}
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

SCHEMA = "bugbountyci.scope_authority_pin.v1"
AUTHORITY = "authoritative_scope.yaml"
FACTS = ("sha256", "records_ref", "built_on", "scope_data_commit")


def _field(text: str, name: str) -> str:
    m = re.search(r"^\s*%s:\s*['\"]?([^'\"\n]*)" % re.escape(name), text, re.M)
    return m.group(1).strip() if m else ""


def _commit(directory: Path) -> str:
    try:
        out = subprocess.run(["git", "-C", str(directory), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=30)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def pin(scope_dir: Path) -> dict:
    path = scope_dir / AUTHORITY
    if not path.is_file():
        raise FileNotFoundError(f"no {AUTHORITY} in {scope_dir}")
    raw = path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    return {
        "schema": SCHEMA,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "records_ref": _field(text, "records_ref"),
        "built_on": _field(text, "built_on"),
        "scope_data_commit": _commit(scope_dir),
        "published_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "producer": "BugBountyCI",
    }


def unchanged(old: dict, new: dict) -> bool:
    return all(str(old.get(k) or "") == str(new.get(k) or "") for k in FACTS)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True, help="a checkout of Tawffik/scope-data")
    ap.add_argument("--out", required=True)
    ap.add_argument("--check", action="store_true", help="do not write; exit 1 when the published pin is out of date")
    a = ap.parse_args(argv)
    out = Path(a.out)
    try:
        new = pin(Path(a.dir))
    except FileNotFoundError as ex:
        print(f"publish_scope_hash: {ex}")
        return 1
    old = {}
    if out.is_file():
        try:
            old = json.loads(out.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            old = {}
    if a.check:
        if unchanged(old, new):
            print("scope pin: in sync (sha256=%s records_ref=%s)" % (new["sha256"][:12], new["records_ref"]))
            return 0
        print("scope pin: OUT OF DATE - published %s/%s, authority %s/%s"
              % (str(old.get("sha256") or "")[:12], old.get("records_ref") or "?",
                 new["sha256"][:12], new["records_ref"] or "?"))
        return 1
    if unchanged(old, new):
        print("scope pin: unchanged (sha256=%s records_ref=%s)" % (new["sha256"][:12], new["records_ref"]))
        return 0
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(new, indent=2) + "\n", encoding="utf-8")
    print("scope pin: published sha256=%s records_ref=%s built_on=%s scope_data_commit=%s"
          % (new["sha256"], new["records_ref"], new["built_on"], new["scope_data_commit"][:12] or "?"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
