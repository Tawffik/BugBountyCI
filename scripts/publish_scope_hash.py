#!/usr/bin/env python3
"""Publish the sha256 of the generated scope authority, keyed by the commit that produced it.

Why this exists: the authority is data, and every reader gets it as a COPY - a base64 secret decoded
into BB_SCOPE_DATA at run time, a vendored copy with its own pin inside another repository. A copy that
checks itself proves nothing: a tampered copy with a refreshed hash is indistinguishable from a
legitimate refresh. So the producer publishes what it built, in a place a reader can fetch without
credentials, and every reader compares its copy against that number instead of against itself.

## The shape, out loud

`scope/PUBLISHED_SCOPE.json` is a HISTORY, not a snapshot, because a consumer pins a commit rather than
"now". A consumer asks about the commit it recorded, which is usually not the current pin.

```json
{
  "schema": "bugbountyci.scope_authority_pin.v2",
  "read_me": "...",
  "current": "<bbci_commit of the newest entry>",
  "pins": {
    "<bbci_commit>": {
      "bbci_commit": "...",        the BugBountyCI commit this pin was generated at
      "sha256": "...",             of authoritative_scope.yaml as built
      "records_ref": "...",        the bounty-targets commit the records were read at
      "built_on": "YYYY-MM-DD",    the build date inside the authority
      "scope_data_commit": "...",  the Tawffik/scope-data commit holding that file
      "published_at": "..."
    }
  },
  "by_sha256": {"<sha256>": "<bbci_commit>"}
}
```

Three lookups, and a consumer needs exactly one of them:

  * by the BugBountyCI commit it recorded        -> `pins[commit]`
  * by the sha256 of the copy it holds           -> `pins[by_sha256[sha256]]`
  * by "whatever is current"                     -> `pins[current]`

A commit that is not in `pins` has no attestation, and that is a real answer: the consumer should say it
could not measure rather than compare against its own copy. `--lookup` exits 2 for that case.

## Usage

  python3 scripts/publish_scope_hash.py --dir ../scope-data --out scope/PUBLISHED_SCOPE.json
  python3 scripts/publish_scope_hash.py --dir ... --out ... --check          # exit 1 when `current` is stale
  python3 scripts/publish_scope_hash.py --lookup <commit-or-sha256> --out ... # print the entry, exit 2 if none

`--check` compares the records against the CURRENT entry, not against HEAD: in CI the checkout is a
merge commit that will never be a pin, and the invariant that matters is "the published current pin
still describes the authority the records produce".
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

SCHEMA = "bugbountyci.scope_authority_pin.v2"
AUTHORITY = "authoritative_scope.yaml"
FACTS = ("sha256", "records_ref", "built_on", "scope_data_commit")
READ_ME = (
    "A history of the scope authority this repository has produced, keyed by the BugBountyCI commit "
    "each pin was generated at. Look up `pins[<the bbci commit you recorded>]`, or "
    "`pins[by_sha256[<the sha256 of the copy you hold>]]`, or `pins[current]` for the newest. A commit "
    "that is not a key has no attestation - say you could not measure rather than comparing against "
    "your own copy. Fields per entry: bbci_commit, sha256, records_ref, built_on, scope_data_commit, "
    "published_at."
)


def _field(text: str, name: str) -> str:
    m = re.search(r"^\s*%s:\s*['\"]?([^'\"\n]*)" % re.escape(name), text, re.M)
    return m.group(1).strip() if m else ""


def _git(args: list[str], cwd: Path) -> str:
    try:
        out = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, text=True, timeout=30)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def entry(scope_dir: Path, bbci_commit: str) -> dict:
    path = scope_dir / AUTHORITY
    if not path.is_file():
        raise FileNotFoundError(f"no {AUTHORITY} in {scope_dir}")
    raw = path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    return {
        "bbci_commit": bbci_commit,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "records_ref": _field(text, "records_ref"),
        "built_on": _field(text, "built_on"),
        "scope_data_commit": _git(["rev-parse", "HEAD"], scope_dir),
        "published_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    }


def load(path: Path) -> dict:
    """Read the pin file, migrating a v1 single object into the history shape."""
    if not path.is_file():
        return {"schema": SCHEMA, "read_me": READ_ME, "current": "", "pins": {}, "by_sha256": {}}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"schema": SCHEMA, "read_me": READ_ME, "current": "", "pins": {}, "by_sha256": {}}
    if isinstance(doc, dict) and isinstance(doc.get("pins"), dict):
        doc.setdefault("schema", SCHEMA)
        doc.setdefault("read_me", READ_ME)
        doc.setdefault("by_sha256", {})
        doc.setdefault("current", "")
        return doc
    legacy = {"schema": SCHEMA, "read_me": READ_ME, "current": "", "pins": {}, "by_sha256": {}}
    if isinstance(doc, dict) and doc.get("sha256"):
        key = str(doc.get("bbci_commit") or "")
        if key:
            legacy["pins"][key] = {k: doc.get(k) for k in ("sha256", "records_ref", "built_on",
                                                           "scope_data_commit", "published_at")}
            legacy["pins"][key]["bbci_commit"] = key
            legacy["current"] = key
            legacy["by_sha256"][str(doc["sha256"])] = key
    return legacy


def same(old: dict, new: dict) -> bool:
    return all(str(old.get(k) or "") == str(new.get(k) or "") for k in FACTS)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", help="a checkout of Tawffik/scope-data")
    ap.add_argument("--out", required=True)
    ap.add_argument("--bbci-commit", default="", help="defaults to HEAD of the checkout this script runs in")
    ap.add_argument("--check", action="store_true", help="exit 1 when the current pin no longer matches the records")
    ap.add_argument("--lookup", default="", help="print the entry for this bbci commit or sha256; exit 2 when there is none")
    a = ap.parse_args(argv)
    out = Path(a.out)
    doc = load(out)

    if a.lookup:
        key = a.lookup.strip()
        hit = doc["pins"].get(key) or doc["pins"].get(str(doc["by_sha256"].get(key, "")))
        if not hit:
            print("scope pin: no attestation for %s - this consumer cannot measure, it must not fall back "
                  "to its own copy" % key, file=sys.stderr)
            return 2
        print(json.dumps(hit, indent=2))
        return 0

    if not a.dir:
        ap.error("--dir is required unless --lookup is used")
    bbci = a.bbci_commit or _git(["rev-parse", "HEAD"], Path(__file__).resolve().parents[1])
    if not bbci:
        print("scope pin: cannot name the BugBountyCI commit this pin belongs to; refusing to publish a "
              "pin with no key", file=sys.stderr)
        return 1
    try:
        new = entry(Path(a.dir), bbci)
    except FileNotFoundError as ex:
        print(f"scope pin: {ex}")
        return 1

    current = doc["pins"].get(doc["current"]) or {}
    if a.check:
        if same(current, new):
            print("scope pin: current pin matches the records (sha256=%s records_ref=%s bbci_commit=%s)"
                  % (new["sha256"][:12], new["records_ref"] or "?", doc["current"][:12]))
            return 0
        print("scope pin: OUT OF DATE - current pin %s/%s, records now %s/%s. Publish it: "
              "python3 scripts/publish_scope_hash.py --dir <scope-data> --out %s"
              % (str(current.get("sha256") or "")[:12], current.get("records_ref") or "?",
                 new["sha256"][:12], new["records_ref"] or "?", out))
        return 1

    if same(current, new):
        # the facts are the same; keep the history as it is rather than churning published_at
        print("scope pin: unchanged (sha256=%s records_ref=%s current=%s)"
              % (new["sha256"][:12], new["records_ref"] or "?", doc["current"][:12]))
        return 0

    doc["pins"][bbci] = new
    doc["by_sha256"][new["sha256"]] = bbci
    doc["current"] = bbci
    doc["schema"] = SCHEMA
    doc["read_me"] = READ_ME
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print("scope pin: published bbci_commit=%s sha256=%s records_ref=%s built_on=%s scope_data_commit=%s "
          "(%d in history)"
          % (bbci[:12], new["sha256"], new["records_ref"] or "?", new["built_on"] or "?",
             new["scope_data_commit"][:12] or "?", len(doc["pins"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
