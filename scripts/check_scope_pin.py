#!/usr/bin/env python3
"""Compare the scope authority this run was provisioned with against the producer's published pin.

The gate decides live traffic with a COPY of the authority: a base64 secret decoded into
BB_SCOPE_DATA. Nothing compared that copy with the file it was copied from, so a programme whose
scope narrowed stayed allowed for as long as nobody re-pasted the secret - the failure mode is
scanning a host that has been removed from a programme's scope.

`scope/PUBLISHED_SCOPE.json` on the `scope-pin` branch is the producer's own statement of what it
built: sha256, records_ref, built_on and the scope-data commit. This compares against it:

  match                                    -> OK
  different, this run's copy is NEWER      -> warn (the pin has not caught up; a refresh is due)
  different, this run's copy is OLDER      -> exit 1 (the run would decide on a stale authority)
  no pin readable                          -> warn (cannot compare; say so rather than pass silently)

Usage: check_scope_pin.py --dir "$BB_SCOPE_DATA" --pin "$RUNNER_TEMP/scope-pin.json"
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

AUTHORITY = "authoritative_scope.yaml"


def _field(text: str, name: str) -> str:
    m = re.search(r"^\s*%s:\s*['\"]?([^'\"\n]*)" % re.escape(name), text, re.M)
    return m.group(1).strip() if m else ""


def _date(value: str):
    try:
        return datetime.date.fromisoformat(str(value))
    except ValueError:
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--pin", required=True)
    a = ap.parse_args(argv)
    authority = Path(a.dir) / AUTHORITY
    if not authority.is_file():
        print(f"scope pin: no {AUTHORITY} in {a.dir}")
        return 1
    raw = authority.read_bytes()
    mine = {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "records_ref": _field(raw.decode("utf-8", errors="replace"), "records_ref"),
        "built_on": _field(raw.decode("utf-8", errors="replace"), "built_on"),
    }
    pin_path = Path(a.pin)
    if not pin_path.is_file():
        print("scope pin: WARN no published pin at %s - this run cannot tell whether its authority "
              "is the one the producer built" % pin_path)
        return 0
    try:
        doc = json.loads(pin_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as ex:
        print("scope pin: WARN the published pin could not be read (%s)" % ex)
        return 0
    # v3 keys entries by the authority's own sha256 with `current` naming the newest; v2 keyed them by
    # the BugBountyCI commit; v1 was a single object. Resolve to one entry whichever shape arrived.
    pin = doc
    if isinstance(doc.get("entries"), dict):
        pin = doc["entries"].get(str(doc.get("current") or "")) or {}
    elif isinstance(doc.get("pins"), dict):
        pin = doc["pins"].get(str(doc.get("current") or "")) or {}
    if isinstance(doc.get("entries"), dict) or isinstance(doc.get("pins"), dict):
        if not pin:
            print("scope pin: WARN the published pin names no current entry; cannot compare")
            return 0
    if mine["sha256"] == str(pin.get("sha256") or ""):
        print("scope pin: OK this run's authority is the published one (records_ref=%s built_on=%s)"
              % (mine["records_ref"] or "?", mine["built_on"] or "?"))
        return 0
    mine_built, pin_built = _date(mine["built_on"]), _date(pin.get("built_on"))
    if mine_built and pin_built and mine_built < pin_built:
        print("scope pin: ERROR this run's authority was built %s and the producer published %s "
              "(sha256 %s vs %s). The copy this run would decide with is stale: a programme's scope "
              "that narrowed after %s may still be allowed here. Re-provision from Tawffik/scope-data."
              % (mine["built_on"], pin.get("built_on"), mine["sha256"][:12],
                 str(pin.get("sha256") or "")[:12], mine["built_on"]))
        return 1
    print("scope pin: WARN this run's authority (sha256 %s, built %s) is not the published one "
          "(sha256 %s, built %s); it is not older, so the pin has not caught up - refresh it with "
          "scripts/publish_scope_hash.py" % (mine["sha256"][:12], mine["built_on"] or "?",
                                             str(pin.get("sha256") or "")[:12], pin.get("built_on") or "?"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
