#!/usr/bin/env python3
"""Derive published_scope.yaml from authoritative_scope.yaml, so the estate has one scope file and not two.

Why this exists. Until 2026-12-15 there were two scope documents and a run could be admitted by one and
refused by the other. The target gate and scripts/scope_guard.py read `authoritative_scope.yaml`. The recon
stage (scripts/recon_stage.py) reads `published_scope.yaml`, filtered to the programme being worked, and
allows a host only by a row carrying `in_scope: true`, `rules_read: true`, `source` and `as_of`. On
2026-12-15 a Doctolib run was admitted by the authority - the wildcards and the named hosts - and then
refused all 50 of its discovered hosts with "not named in the programme's published scope", because the
published file carried no Doctolib row at all. The run died at the recon stage and 76 steps never ran.
That is not a data problem: two files that can disagree will disagree.

So the published file is now generated from the authority, in the same step that provisions the records,
and it is never hand-maintained. One source of truth, one schema, one parser.

    python3 scripts/published_scope_from_authority.py --out "$BB_SCOPE_DATA/published_scope.yaml"
    python3 scripts/published_scope_from_authority.py --require-programme doctolib     # fail if it has no row
    python3 scripts/published_scope_from_authority.py --check other.yaml               # compare a copy

Refusals are loud and named:
  - the authority yields no row at all                     -> exit 1 (an empty scope is not "nothing in scope")
  - --require-programme names a programme with no in_scope row -> exit 1
  - a generated row is missing a field recon_stage needs    -> exit 1
  - --check finds a copy that disagrees                     -> exit 1, naming the row counts and the first
                                                               difference, which is the check that would have
                                                               caught the 49 `- asset:` rows the secret carried
                                                               against the 6 `- host:` rows in the repository.
"""
from __future__ import annotations

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scope"))

SCHEMA_NOTE = (
    "# GENERATED from authoritative_scope.yaml by scripts/published_scope_from_authority.py. Do not hand-edit.\n"
    "# The recon stage reads this file and allows a host only by a row with in_scope: true, rules_read: true,\n"
    "# a source and an as_of date. The authority is the only input, so the two files cannot disagree.\n"
)


def _load_authority(path):
    import yaml
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _as_of(prog, doc):
    approval = prog.get("approval") or {}
    value = approval.get("on") or (doc.get("generated") or {}).get("built_on")
    return str(value) if value else ""


def rows_from_authority(doc):
    """One row per enabled pattern and per deny entry, for every programme the authority carries as live."""
    rows, warnings = [], []
    for prog in doc.get("programs") or []:
        if not prog.get("live"):
            continue
        program = prog.get("id") or ""
        source = prog.get("source") or ""
        as_of = _as_of(prog, doc)
        rps = prog.get("rate_limit_rps")
        enabled = prog.get("in_scope") or []
        if not enabled:
            warnings.append(f"{program}: live with no enabled pattern, so it contributes no in_scope row")
        # `rules_read` is what recon_stage requires before it allows a host, so it may only be true when the
        # authority says the programme's terms were read. Until 2026-12-15 it was stamped true on every row, and
        # the authority carries `bbci-measurement` with evidence `legacy_label_copied_unverified` - nine hosts
        # whose terms nobody read, published as if they had been, and a verdict page reading them as
        # policy_page_read. A generated field that asserts something the input does not say is the same defect as
        # a hand-written one.
        rules_read = (prog.get("evidence") == "policy_page_read")
        for entry in enabled:
            rows.append({
                "host": entry.get("pattern"),
                "program": program,
                "in_scope": True,
                "source": source,
                "as_of": as_of,
                "rules_read": rules_read,
                "evidence": prog.get("evidence") or "",
                "rate_limit_rps": rps,
                "note": entry.get("note") or "enabled pattern from the authority",
            })
        for entry in prog.get("excluded") or []:
            rows.append({
                "host": entry.get("pattern"),
                "program": program,
                "in_scope": False,
                "source": source,
                "as_of": as_of,
                "rules_read": rules_read,
                "evidence": prog.get("evidence") or "",
                "rate_limit_rps": rps,
                "note": entry.get("note") or "deny entry from the authority",
            })
    return rows, warnings


def validate(rows):
    """Every field recon_stage reads, checked before the file is written."""
    problems = []
    for i, r in enumerate(rows):
        where = f"row {i} ({r.get('host')!r})"
        if not r.get("host"):
            problems.append(f"{where}: no host")
        if not r.get("program"):
            problems.append(f"{where}: no program")
        if not isinstance(r.get("in_scope"), bool):
            problems.append(f"{where}: in_scope is not a boolean")
        if r.get("in_scope") is True:
            if not r.get("source"):
                problems.append(f"{where}: in_scope but no source, so recon_stage would ignore it")
            if not r.get("as_of"):
                problems.append(f"{where}: in_scope but no as_of, so recon_stage would ignore it")
            if not isinstance(r.get("rules_read"), bool):
                problems.append(f"{where}: rules_read is not a boolean")
            # in_scope with rules_read false is a real state, not a defect: the host is published in scope and the
            # terms were never read, so recon_stage must skip it and say why. What is a defect is rules_read true
            # on a row whose programme evidence is not a policy page read - the generator would be asserting what
            # it was never told.
            if r.get("rules_read") is True and r.get("evidence") not in ("policy_page_read",):
                problems.append(f"{where}: rules_read is true and the programme evidence is {r.get('evidence')!r}")
    return problems


def write(rows, out):
    import yaml
    body = yaml.safe_dump({"hosts": rows}, sort_keys=False, allow_unicode=True, width=100)
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(SCHEMA_NOTE)
        fh.write(body)


def key_of(row):
    return (str(row.get("host") or "").lower(), str(row.get("program") or ""), bool(row.get("in_scope")))


def compare(mine, other_path):
    """Compare a copy against the generated rows by identity, not by bytes."""
    import yaml
    try:
        with open(other_path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError) as exc:
        return [f"the copy at {other_path} cannot be read as YAML ({exc})"]
    other = doc.get("hosts") or doc.get("host") or []
    if isinstance(other, dict):
        other = [dict(v or {}, host=k) for k, v in other.items()]
    a = {key_of(r) for r in mine}
    b = {key_of(r) for r in other}
    if a == b:
        return []
    out = [f"the copy at {other_path} does not match the authority: {len(other)} row(s) there, "
           f"{len(mine)} here, {len(b - a)} only there, {len(a - b)} only here"]
    for item in sorted(b - a)[:3]:
        out.append(f"  only in the copy: {item}")
    for item in sorted(a - b)[:3]:
        out.append(f"  only in the authority: {item}")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--authority", default=None, help="default: the authority inside BB_SCOPE_DATA")
    ap.add_argument("--out", default=None, help="where to write published_scope.yaml")
    ap.add_argument("--require-programme", default=None, help="refuse unless this programme has an in_scope row")
    ap.add_argument("--check", default=None, help="compare this copy against the authority instead of writing")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args(argv)

    authority = a.authority
    if not authority:
        try:
            import scope_paths
            authority = scope_paths.authority()
        except Exception as exc:  # noqa: BLE001
            print(f"REFUSED  cannot resolve the authority ({exc})", file=sys.stderr)
            return 1
    if not os.path.isfile(authority):
        print(f"REFUSED  no authority at {authority}", file=sys.stderr)
        return 1

    doc = _load_authority(authority)
    rows, warnings = rows_from_authority(doc)
    for w in warnings:
        print(f"warning  {w}", file=sys.stderr)
    if not rows:
        print("REFUSED  the authority yields no row at all: an empty published scope reads as "
              "'nothing is in scope', which is an absence recorded as an answer", file=sys.stderr)
        return 1
    problems = validate(rows)
    if problems:
        print("REFUSED  the generated rows are not usable by recon_stage:", file=sys.stderr)
        for p in problems[:10]:
            print(f"  {p}", file=sys.stderr)
        return 1

    if a.check:
        diffs = compare(rows, a.check)
        if diffs:
            print("REFUSED  " + diffs[0], file=sys.stderr)
            for d in diffs[1:]:
                print(d, file=sys.stderr)
            return 1
        if not a.quiet:
            print(f"the copy at {a.check} matches the authority: {len(rows)} row(s)")
        return 0

    if a.require_programme:
        mine = [r for r in rows if r.get("program") == a.require_programme and r.get("in_scope") is True]
        if not mine:
            known = sorted({r.get("program") for r in rows if r.get("in_scope") is True})
            print(f"REFUSED  programme '{a.require_programme}' has no in_scope row in the authority, so the "
                  f"recon stage would refuse every host it discovers. Programmes that do have one: "
                  f"{', '.join(known) or 'none'}", file=sys.stderr)
            return 1

    if a.out:
        write(rows, a.out)
        if not a.quiet:
            ins = sum(1 for r in rows if r.get("in_scope") is True)
            print(f"wrote {a.out}: {len(rows)} row(s), {ins} in_scope, {len(rows) - ins} deny")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
