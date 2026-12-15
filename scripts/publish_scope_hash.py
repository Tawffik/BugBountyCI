#!/usr/bin/env python3
"""Publish what the scope authority is, keyed by its own identity.

Why this exists: the authority is data, and every reader gets it as a COPY - a base64 secret decoded
into BB_SCOPE_DATA at run time, a vendored copy with its own pin inside another repository. A copy that
checks itself proves nothing: a tampered copy with a refreshed hash is indistinguishable from a
legitimate refresh. So the producer publishes what it built, in a place a reader can fetch without
credentials, and every reader compares its copy against that number instead of against itself.

## Which identity is the right one

The sha256 of the file, plus the two things that produced it, plus the commit that holds that exact
file. Measured on 2026-12-15, because the first answer given was wrong:

  * **`records_ref`** - the `Tawffik/bounty-targets` commit its records were read at. This is the axis
    that says what the authority was built from.
  * **`authority_repo` + `authority_commit`** - where that exact file lives. This moved: the authority
    was in **`Tawffik/BugBountyCI`** until `00ed797` (2026-12-13 23:03, "no live-target data and no
    scope records in the tree") removed it, and in **`Tawffik/scope-data`** from then on. A pin that
    names only one of those two is right for one period and wrong for the other.

`bbci_commit` is recorded as well, because a consumer already carries one, but it says only where the
pin was published from. Do not compare it as an identity.

The 2026-12-12 pin `2e514fd4` proves the point: it was said on 2026-12-15 that no BugBountyCI commit
contains the authority, and that is false for that date. `git show a789869:scope/authoritative_scope.yaml`
is byte-identical to `2e514fd4`, and rebuilding from `scope_build.py@a789869` + `approvals.yaml@a789869`
+ records `@3465b9d` reproduces the same bytes. So the honest entry for it is
`authority_repo=Tawffik/BugBountyCI, authority_commit=a789869, records_ref=3465b9d` - not today's
`scope-data` commit. See `AUDIT/AUTHORITY_PROVENANCE_2026-12-15.md`.

## The shape, out loud

```json
{
  "schema": "bugbountyci.scope_authority_pin.v3",
  "read_me": "…the lookups, in the file itself…",
  "current": "<sha256 of the newest entry>",
  "entries": {
    "<sha256>": {"sha256": "…", "records_ref": "…", "built_on": "YYYY-MM-DD",
                 "authority_repo": "…", "authority_commit": "…",
                 "bbci_commit": "…", "published_at": "…"}
  },
  "by_records_ref":       {"<records_ref>":       "<sha256>"},
  "by_authority_commit":  {"<authority_commit>":  "<sha256>"},
  "by_bbci_commit":       {"<bbci_commit>":       "<sha256>"}
}
```

Every entry carries its own identity, so a hit by any index tells the consumer what it landed on without
it having to know which index it used.

## Usage

  python3 scripts/publish_scope_hash.py --dir ../scope-data --out scope/PUBLISHED_SCOPE.json
  python3 scripts/publish_scope_hash.py --dir ... --out ... --check
  python3 scripts/publish_scope_hash.py --lookup <sha256|records_ref|authority_commit|bbci_commit> --out ...
  python3 scripts/publish_scope_hash.py --import-entry entry.json --out ...   # add a historical entry

`--check` compares the records with the CURRENT entry, not with HEAD: in CI the checkout is a merge
commit that will never be a pin, and the invariant is "the current pin still describes the authority the
records produce". `--lookup` exits 2 when there is no attestation, which is the "could not measure"
state a consumer should report rather than falling back to its own copy.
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

SCHEMA = "bugbountyci.scope_authority_pin.v3"
AUTHORITY = "authoritative_scope.yaml"
FACTS = ("sha256", "records_ref", "built_on", "authority_repo", "authority_commit")
INDEXES = {"by_records_ref": "records_ref", "by_authority_commit": "authority_commit",
           "by_bbci_commit": "bbci_commit"}
IDENTITY = ("sha256", "records_ref", "built_on", "authority_repo", "authority_commit",
            "bbci_commit", "published_at")
READ_ME = (
    "One entry per version of the scope authority, keyed by the sha256 of authoritative_scope.yaml. "
    "Each entry carries its own identity: sha256, records_ref (the bounty-targets commit the records "
    "were read at), authority_repo and authority_commit (the repository and commit that hold that "
    "exact file - Tawffik/BugBountyCI until 2026-12-13, Tawffik/scope-data from then on), plus "
    "built_on, bbci_commit (where the pin was published from) and published_at. Look up "
    "entries[<sha256 of your copy>], entries[by_records_ref[<ref>]], "
    "entries[by_authority_commit[<commit>]] or entries[current] for the newest. A value that is not an "
    "index key has no attestation: report that you could not measure rather than comparing against "
    "your own copy."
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
        "sha256": hashlib.sha256(raw).hexdigest(),
        "records_ref": _field(text, "records_ref"),
        "built_on": _field(text, "built_on"),
        "authority_repo": "Tawffik/scope-data",
        "authority_commit": _git(["rev-parse", "HEAD"], scope_dir),
        "bbci_commit": bbci_commit,
        "published_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    }


def _empty() -> dict:
    return {"schema": SCHEMA, "read_me": READ_ME, "current": "", "entries": {},
            "by_records_ref": {}, "by_authority_commit": {}, "by_bbci_commit": {}}


def load(path: Path) -> dict:
    """Read the pin file, migrating the v1 single object and the v2 commit-keyed map."""
    if not path.is_file():
        return _empty()
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return _empty()
    if not isinstance(doc, dict):
        return _empty()
    if isinstance(doc.get("entries"), dict):
        doc.setdefault("schema", SCHEMA)
        doc.setdefault("read_me", READ_ME)
        doc.setdefault("current", "")
        for idx in INDEXES:
            doc.setdefault(idx, {})
        return doc
    out = _empty()
    legacy = []
    if isinstance(doc.get("pins"), dict):                 # v2
        legacy = [e for e in doc["pins"].values() if isinstance(e, dict) and e.get("sha256")]
        if doc.get("current") and isinstance(doc["pins"].get(doc["current"]), dict):
            out["current"] = doc["pins"][doc["current"]].get("sha256", "")
    elif doc.get("sha256"):                              # v1
        legacy = [doc]
        out["current"] = doc["sha256"]
    for e in legacy:
        migrated = {k: e.get(k, "") for k in IDENTITY}
        if not migrated.get("authority_commit") and e.get("scope_data_commit"):
            migrated["authority_commit"] = e["scope_data_commit"]
            migrated["authority_repo"] = "Tawffik/scope-data"
        out["entries"][e["sha256"]] = migrated
        for idx, field in INDEXES.items():
            if e.get(field):
                out[idx][str(e[field])] = e["sha256"]
    return out


def same(old: dict, new: dict) -> bool:
    return all(str(old.get(k) or "") == str(new.get(k) or "") for k in FACTS)


def resolve(doc: dict, value: str):
    value = (value or "").strip()
    if not value:
        return None
    if value in doc["entries"]:
        return doc["entries"][value]
    for idx in INDEXES:
        sha = doc[idx].get(value)
        if sha and sha in doc["entries"]:
            return doc["entries"][sha]
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", help="a checkout of Tawffik/scope-data")
    ap.add_argument("--out", required=True)
    ap.add_argument("--bbci-commit", default="", help="defaults to HEAD of the checkout this script runs in")
    ap.add_argument("--check", action="store_true", help="exit 1 when the current pin no longer matches the records")
    ap.add_argument("--lookup", default="", help="print the entry for a sha256, records_ref, authority_commit or bbci_commit")
    ap.add_argument("--import-entry", default="", help="merge one entry from this JSON file into the history")
    a = ap.parse_args(argv)
    out = Path(a.out)
    doc = load(out)

    if a.import_entry:
        try:
            with open(a.import_entry, encoding="utf-8") as f:
                new = json.load(f)
        except (OSError, json.JSONDecodeError) as ex:
            print(f"scope pin: cannot read the entry: {ex}", file=sys.stderr)
            return 1
        missing = [k for k in ("sha256", "records_ref", "built_on", "authority_repo", "authority_commit")
                   if not str(new.get(k) or "").strip()]
        if missing:
            print("scope pin: refusing to import an entry with no %s - an entry that does not name its "
                  "own identity is the thing this file exists to prevent" % ", ".join(missing),
                  file=sys.stderr)
            return 1
        new.setdefault("bbci_commit", "")
        new.setdefault("published_at", datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"))
        doc["entries"][new["sha256"]] = {k: new.get(k, "") for k in IDENTITY}
        for idx, field in INDEXES.items():
            if new.get(field):
                doc[idx][str(new[field])] = new["sha256"]
        doc["schema"] = SCHEMA
        doc["read_me"] = READ_ME
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print("scope pin: imported sha256=%s records_ref=%s authority=%s@%s (%d in history)"
              % (new["sha256"][:12], new["records_ref"], new["authority_repo"],
                 str(new["authority_commit"])[:12], len(doc["entries"])))
        return 0

    if a.lookup:
        hit = resolve(doc, a.lookup)
        if not hit:
            print("scope pin: no attestation for %s - this consumer cannot measure, and must not fall "
                  "back to its own copy" % a.lookup, file=sys.stderr)
            return 2
        print(json.dumps(hit, indent=2))
        return 0

    if not a.dir:
        ap.error("--dir is required unless --lookup or --import-entry is used")
    bbci = a.bbci_commit or _git(["rev-parse", "HEAD"], Path(__file__).resolve().parents[1])
    try:
        new = entry(Path(a.dir), bbci)
    except FileNotFoundError as ex:
        print(f"scope pin: {ex}")
        return 1

    current = doc["entries"].get(doc["current"]) or {}
    if a.check:
        if same(current, new):
            print("scope pin: current pin matches the records (sha256=%s records_ref=%s "
                  "authority=%s@%s)"
                  % (new["sha256"][:12], new["records_ref"] or "?", new["authority_repo"],
                     str(new["authority_commit"])[:12]))
            return 0
        print("scope pin: OUT OF DATE - current %s/%s, records now %s/%s. Publish it: "
              "python3 scripts/publish_scope_hash.py --dir <scope-data> --out %s"
              % (str(current.get("sha256") or "")[:12], current.get("records_ref") or "?",
                 new["sha256"][:12], new["records_ref"] or "?", out))
        return 1

    if same(current, new):
        # same authority; record where this pin was published from, keep the first published_at
        if bbci and doc["by_bbci_commit"].get(bbci) != new["sha256"]:
            doc["by_bbci_commit"][bbci] = new["sha256"]
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            print("scope pin: unchanged authority (sha256=%s); recorded bbci_commit=%s as a publisher of it"
                  % (new["sha256"][:12], bbci[:12]))
            return 0
        print("scope pin: unchanged (sha256=%s records_ref=%s)"
              % (new["sha256"][:12], new["records_ref"] or "?"))
        return 0

    doc["entries"][new["sha256"]] = new
    for idx, field in INDEXES.items():
        if new.get(field):
            doc[idx][str(new[field])] = new["sha256"]
    doc["current"] = new["sha256"]
    doc["schema"] = SCHEMA
    doc["read_me"] = READ_ME
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print("scope pin: published sha256=%s records_ref=%s authority=%s@%s built_on=%s "
          "bbci_commit=%s (%d in history)"
          % (new["sha256"], new["records_ref"] or "?", new["authority_repo"],
             str(new["authority_commit"])[:12] or "?", new["built_on"] or "?", bbci[:12],
             len(doc["entries"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
