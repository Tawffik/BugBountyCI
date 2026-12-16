#!/usr/bin/env python3
"""check_contract - one checker for the four artefacts the three stages hand to each other.

The wiring the estate is missing is not code between the stages, it is an agreed shape at each seam. This
file holds the four shapes down as schemas in `schemas/` and checks one artefact against its schema, so a
seam that does not meet can be seen without pointing anything at a target:

  recon-request   radar emits, recon consumes   schemas/zt.recon-request.v1.schema.json
  recon-output    recon produces, analyse_recon consumes
                                                schemas/zt.recon-output.v1.schema.json
  hunt-queue      analyse_recon produces, hunt_plan consumes
                                                schemas/bounty-targets.hunt-queue.v1.schema.json
  hunt-plan       hunt_plan produces, the round consumes
                                                schemas/bounty-targets.hunt-plan.v1.schema.json

Three of the four are documents. The recon output is a directory, so its schema is a manifest: the paths
the consumer reads, which of them a run must produce, and the shape of each file. A schema that described
one file would describe a recon run that does not exist.

  python3 scripts/check_contract.py --contract hunt-queue --path evidence/analysis-stage/doctolib-queue.jsonl
  python3 scripts/check_contract.py --contract recon-output --path ../bounty-targets/programmes/doctolib/recon/extracted
  python3 scripts/check_contract.py --contract chain --request req.json --recon DIR --queue q.jsonl --plan p.json
  python3 scripts/check_contract.py --estate --bounty-targets ../bounty-targets

Exit: 0 the artefact matches the contract, 1 it does not (and every refusal names the pointer), 2 cannot run.

The validator is the subset `tests/test_sra_handoff_schema.py` already carries, lifted here so the check runs
outside pytest and needs no package the suite does not install (the suite installs pytest and pyyaml only).
"""
import argparse
import glob
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCHEMA_DIR = os.path.join(ROOT, "schemas")

CONTRACTS = {
    "recon-request": "zt.recon-request.v1.schema.json",
    "recon-output": "zt.recon-output.v1.schema.json",
    "hunt-queue": "bounty-targets.hunt-queue.v1.schema.json",
    "hunt-plan": "bounty-targets.hunt-plan.v1.schema.json",
}


# ---------------------------------------------------------------------------------------------------------
# The validator: enough of JSON Schema to hold a seam honest, and nothing that needs installing.
# ---------------------------------------------------------------------------------------------------------

def _type_ok(value, expected):
    kinds = expected if isinstance(expected, list) else [expected]
    for kind in kinds:
        if kind == "null" and value is None:
            return True
        if kind == "string" and isinstance(value, str):
            return True
        if kind == "integer" and isinstance(value, int) and not isinstance(value, bool):
            return True
        if kind == "number" and isinstance(value, (int, float)) and not isinstance(value, bool):
            return True
        if kind == "boolean" and isinstance(value, bool):
            return True
        if kind == "array" and isinstance(value, list):
            return True
        if kind == "object" and isinstance(value, dict):
            return True
    return False


def validate(value, schema, root, path="$"):
    """Every way this value fails this schema, as pointers. An empty list is a pass."""
    errs = []
    if "$ref" in schema:
        node = root
        for part in schema["$ref"].lstrip("#/").split("/"):
            node = node[part]
        return validate(value, node, root, path)
    if "anyOf" in schema:
        for option in schema["anyOf"]:
            if not validate(value, option, root, path):
                break
        else:
            errs.append("%s: matches none of the allowed shapes (%s)"
                        % (path, ", ".join(json.dumps(o.get("required") or o.get("type") or o)[:60]
                                           for o in schema["anyOf"])))
    if "const" in schema and value != schema["const"]:
        errs.append("%s: expected the literal %r, got %r" % (path, schema["const"], value))
    if "enum" in schema and value not in schema["enum"]:
        errs.append("%s: %r is not one of %s" % (path, value, schema["enum"]))
    if "type" in schema and not _type_ok(value, schema["type"]):
        errs.append("%s: expected %r, got %s" % (path, schema["type"], type(value).__name__))
        return errs
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errs.append("%s: shorter than %d character(s)" % (path, schema["minLength"]))
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errs.append("%s: %r does not match %s" % (path, value[:80], schema["pattern"]))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errs.append("%s: %r is below the minimum %r" % (path, value, schema["minimum"]))
        if "maximum" in schema and value > schema["maximum"]:
            errs.append("%s: %r is above the maximum %r" % (path, value, schema["maximum"]))
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errs.append("%s: %d item(s), fewer than the %d required" % (path, len(value), schema["minItems"]))
        if isinstance(schema.get("items"), dict):
            for i, item in enumerate(value):
                errs.extend(validate(item, schema["items"], root, "%s[%d]" % (path, i)))
    if isinstance(value, dict):
        for key in schema.get("required") or []:
            if key not in value:
                errs.append("%s: missing %r" % (path, key))
        props = schema.get("properties") or {}
        for key, sub in props.items():
            if key in value:
                errs.extend(validate(value[key], sub, root, "%s.%s" % (path, key)))
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errs.append("%s: %r is not a field of this contract" % (path, key))
    return errs


def load_schema(name):
    with open(os.path.join(SCHEMA_DIR, CONTRACTS[name]), encoding="utf-8") as fh:
        return json.load(fh)


# ---------------------------------------------------------------------------------------------------------
# The four checks
# ---------------------------------------------------------------------------------------------------------

HOST_RE = re.compile(r"^(?:\*\.)?[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$")


def named_by_record(record, host):
    """Is `host` named by the record's in_scope_hosts? Exact, or by one wildcard level. Never a suffix test."""
    for entry in record.get("in_scope_hosts") or []:
        entry = str(entry).strip().lower()
        if entry == host:
            return True
        if entry.startswith("*.") and host.endswith(entry[1:]) and host.count(".") == entry.count("."):
            return True
    return False


def check_recon_request(path, repo):
    """The document, then the two joins the document cannot make on its own: the record it names, and the
    host it points at."""
    schema = load_schema("recon-request")
    doc = json.load(open(path, encoding="utf-8"))
    errs = validate(doc, schema, schema)
    if errs:
        return errs, []
    notes = []
    record_path = os.path.join(repo, doc["record"]["path"])
    if not os.path.isfile(record_path):
        errs.append("$.record.path: %s does not exist under %s, so the request names a record nobody can read"
                    % (doc["record"]["path"], repo))
        return errs, notes
    with open(record_path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    if digest != doc["record"]["sha256"]:
        errs.append("$.record.sha256: the record at %s is %s, the request names %s - the request was built from a "
                    "record that has since changed" % (doc["record"]["path"], digest[:12], doc["record"]["sha256"][:12]))
    record = json.load(open(record_path, encoding="utf-8"))
    if record.get("slug") != doc["slug"]:
        errs.append("$.slug: the request says %r and the record at %s says %r"
                    % (doc["slug"], doc["record"]["path"], record.get("slug")))
    target = doc["target"].lower()
    if not named_by_record(record, target):
        errs.append("$.target: %r is not named by %s's in_scope_hosts, so the run would point at a host the "
                    "programme's own record does not cover" % (target, doc["record"]["path"]))
    auth = record.get("authorisation_reference")
    if auth and doc["authorisation"]["reference"] != auth:
        errs.append("$.authorisation.reference: the request says %r and the record says %r"
                    % (doc["authorisation"]["reference"], auth))
    return errs, notes


def check_recon_output(path, contract=None):
    """A directory, against the manifest: which paths must be there, which may be absent, and what each file
    must look like when it is."""
    if not os.path.isdir(path):
        return ["$: %s is not a directory" % path], []
    schema = contract or load_schema("recon-output")
    errs, notes = [], []
    for pattern in schema["must_produce"]:
        if not glob.glob(os.path.join(path, pattern), recursive=True):
            errs.append("$: required path missing: %s (a run without it is not a recon run this queue can read)"
                        % pattern)
    for pattern in schema["may_omit"]:
        if not glob.glob(os.path.join(path, pattern), recursive=True):
            notes.append("expected path absent: %s - the consumer must record it as NOT MEASURED, not as zero"
                         % pattern)
    files = schema["shapes"]
    for pattern, spec in files.items():
        matches = glob.glob(os.path.join(path, pattern), recursive=True)
        for match in sorted(matches):
            rel = os.path.relpath(match, path)
            file_errs, file_notes = validate_file(match, spec, rel, schema)
            errs.extend(file_errs)
            notes.extend(file_notes)
    # The flat shape the estate also has on disk. Named here rather than left to the reader: a directory of
    # `detection__hunter_queue_preview.txt` files is a run written before the consumer's layout existed, and the
    # consumer reads none of it.
    flat = [os.path.basename(f) for f in glob.glob(os.path.join(path, "*__*"))]
    if flat:
        notes.append("%d file(s) carry the flat `dir__name` shape (%s...), which no reader in analyse_recon opens"
                     % (len(flat), ", ".join(sorted(flat)[:3])))
    return errs, notes


def validate_file(full, spec, rel, root):
    """(errors, notes) for one file. A note is a measurement the contract wants reported rather than refused."""
    kind = spec["kind"]
    if kind == "text":
        try:
            with open(full, encoding="utf-8", errors="replace") as fh:
                fh.read()
        except OSError as exc:
            return ["%s: cannot be read (%s)" % (rel, exc)], []
        return [], []
    if kind in ("json", "jsonl"):
        try:
            if kind == "json":
                doc = json.load(open(full, encoding="utf-8"))
                return validate(doc, spec["fields"], root, rel), []
            errs = []
            with open(full, encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                    except ValueError as exc:
                        errs.append("%s:%d: not JSON (%s)" % (rel, n, exc))
                        continue
                    errs.extend(validate(row, spec["item"], root, "%s:%d" % (rel, n)))
            return errs, []
        except ValueError as exc:
            return ["%s: not JSON (%s)" % (rel, exc)], []
    if kind == "lines":
        errs, notes = [], []
        producer = re.compile(spec.get("producer_pattern") or spec["line_pattern"])
        reader = re.compile(spec.get("reader_pattern") or spec.get("producer_pattern") or spec["line_pattern"])
        seen = read_ok = 0
        entries = 0
        entry_re = re.compile(spec["entry_pattern"]) if spec.get("entry_pattern") else None
        dropped = []
        with open(full, encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                s = line.rstrip("\n")
                if not s.strip() or s.lstrip().startswith(spec.get("comment_prefix", "#")):
                    continue
                seen += 1
                if not producer.search(s):
                    errs.append("%s:%d: %r is not a line this producer writes (%s)"
                                % (rel, n, s[:70], spec.get("producer_pattern") or spec["line_pattern"]))
                elif reader.search(s):
                    read_ok += 1
                    if entry_re is not None and entry_re.search(s):
                        entries += 1
                else:
                    if entry_re is None or entry_re.search(s):
                        if entry_re is not None:
                            entries += 1
                        dropped.append((n, s[:60]))
        # What the reader takes from the file is the seam, so it is counted rather than assumed. A file whose lines
        # the reader cannot match is a branch of the queue that can only ever produce zero rows.
        unit = "entry(ies)" if entry_re is not None else "line(s)"
        denom = entries if entry_re is not None else seen
        if seen and not read_ok:
            notes.append("%s: the reader's pattern matches 0 of %d %s, so this file can only ever produce zero rows"
                         % (rel, denom, unit))
        elif dropped:
            notes.append("%s: the reader's pattern matches %d of %d %s; %d dropped (first: %r)"
                         % (rel, read_ok, denom, unit, len(dropped), dropped[0][1]))
        return errs, notes
    return ["%s: unknown file kind %r" % (rel, kind)], []


def check_hunt_queue(path, class_map=None):
    """Every row against the row schema, then the rules that belong to the file rather than the row: rank is a
    position, so it starts at 1 and never repeats."""
    schema = load_schema("hunt-queue")
    errs, notes, rows = [], [], []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError as exc:
                errs.append("$:%d: not JSON (%s)" % (n, exc))
                continue
            rows.append((n, row))
            errs.extend(validate(row, schema["$defs"]["row"], schema, "$:%d" % n))
    ranks = [row.get("rank") for _, row in rows]
    if ranks:
        if sorted(ranks) != list(range(1, len(ranks) + 1)):
            dupes = sorted({r for r in ranks if ranks.count(r) > 1})
            gaps = [i for i in range(1, len(ranks) + 1) if i not in ranks]
            errs.append("$: rank is a position and this file's ranks are not 1..%d (duplicated: %s, missing: %s)"
                        % (len(ranks), dupes[:5], gaps[:5]))
    if class_map:
        mapdoc = json.load(open(class_map, encoding="utf-8"))
        plannable = {str(c.get("queue_class") or "").strip().lower() for c in mapdoc.get("classes") or []}
        reachable = [row for _, row in rows if str(row.get("class") or "").strip().lower() in plannable]
        notes.append("class map %s holds %d class(es): %d of %d queue row(s) are in a class the plan stage can "
                     "plan; the other %d would be refused by hunt_plan with 'the class map has no entry for it'"
                     % (os.path.basename(class_map), len(plannable), len(reachable), len(rows),
                        len(rows) - len(reachable)))
    return errs, notes, rows


def check_hunt_plan(path, queue=None):
    schema = load_schema("hunt-plan")
    doc = json.load(open(path, encoding="utf-8"))
    errs = validate(doc, schema, schema)
    if errs:
        return errs, []
    notes = []
    if doc["request"]["body"] is None and doc["request"]["method"] in ("POST", "PUT", "PATCH"):
        errs.append("$.request.body: a %s with no body is a request that answers and measures nothing"
                    % doc["request"]["method"])
    if queue:
        citations = set()
        with open(queue, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    citations.add(str(json.loads(line).get("citation") or ""))
        want = doc["queue_row"]["citation"]
        if want not in citations:
            errs.append("$.queue_row.citation: %r is not a citation in %s, so the plan rests on a row the queue "
                        "does not contain" % (want[:70], os.path.basename(queue)))
    return errs, notes


# ---------------------------------------------------------------------------------------------------------
# The chain, and the estate
# ---------------------------------------------------------------------------------------------------------

def domain_of(host):
    """The registrable domain as far as this contract can see it: the last two labels. Not a public-suffix list, and
    it does not need to be - it is used only to ask whether a queue and a request are about the same programme."""
    parts = str(host or "").lower().lstrip("*.").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else ""


def queue_matches_target(queue, target):
    """(http assets, how many are under the target's domain) - the join that says the queue was built from a run of
    the programme the request names, which nothing else on a queue row carries."""
    domain = domain_of(target)
    total = under = 0
    with open(queue, encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            asset = str(json.loads(line).get("asset") or "")
            if not asset.startswith("http"):
                continue
            total += 1
            host = re.sub(r"^https?://", "", asset).split("/")[0].split(":")[0]
            if domain_of(host) == domain:
                under += 1
    return total, under


def check_chain(args):
    """One approved programme in, one planned request out, and the first seam that does not meet, named."""
    report, failed = [], None
    steps = (
        ("recon-request", lambda: check_recon_request(args.request, args.repo)[0]),
        ("recon-output", lambda: check_recon_output(args.recon)[0]),
        ("hunt-queue", lambda: check_hunt_queue(args.queue, args.class_map)[0]),
        ("hunt-plan", lambda: check_hunt_plan(args.plan, args.queue)[0]),
    )
    for name, run in steps:
        try:
            errs = run()
        except (OSError, ValueError) as exc:
            errs = ["$: %s could not be read (%s)" % (name, exc)]
        report.append((name, errs))
        if errs and failed is None:
            failed = name
    # The four artefacts are one chain only if they are about one programme. A queue row carries no programme name, so
    # the join is the host: the request names a target, and the queue's http assets should sit under its domain. Assets
    # on other hosts are the run reaching elsewhere, which the scope join is for, so that case is reported and does not
    # fail the chain.
    if args.request and args.queue:
        try:
            target = json.load(open(args.request, encoding="utf-8"))["target"]
            total, under = queue_matches_target(args.queue, target)
            if total and not under:
                errs = ["$: none of the %d http asset(s) in %s is under %s's domain, so the queue was built from a run "
                        "of some other programme" % (total, os.path.basename(args.queue), target)]
                report.append(("queue-is-for-this-programme", errs))
                failed = failed or "queue-is-for-this-programme"
            elif total:
                report.append(("queue-is-for-this-programme: %d of %d http asset(s) under %s"
                               % (under, total, domain_of(target)), []))
        except (OSError, ValueError, KeyError):
            pass
    return report, failed


def candidate_request(record_path, repo):
    """The recon request a producer would have to write from this record alone, with every field it cannot
    supply named. This is the measurement of the radar->recon seam, made without a producer existing."""
    record = json.load(open(record_path, encoding="utf-8"))
    with open(record_path, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    hosts = [str(h) for h in record.get("in_scope_hosts") or []]
    # A listing on a store is in scope and is not a host a recon run can be pointed at. The record does not say which
    # of its concrete hosts is the programme's own surface, so a producer that picks one is making a decision the
    # record has not made - measured on doctolib 2026-12-16: 14 in-scope hosts, of which the first is apps.apple.com.
    STOREFRONT = ("apps.apple.com", "play.google.com", "apps.microsoft.com", "appgallery.huawei.com")
    concrete = [h for h in hosts
                if HOST_RE.match(h) and not h.startswith("*.") and "/" not in h and h not in STOREFRONT]
    doc = {
        "schema": "zt.recon-request.v1",
        "slug": str(record.get("slug") or ""),
        "target": concrete[0] if concrete else "",
        "programme": str(record.get("programme") or ""),
        "platform": str(record.get("platform") or ""),
        "record": {"path": os.path.relpath(record_path, repo), "sha256": digest},
        "authorisation": {
            "reference": str(record.get("authorisation_reference") or ""),
            "kind": str(record.get("authorisation_reference_kind") or ""),
            "read_on": str(record.get("read_on") or ""),
        },
        "requested_at": "1970-01-01T00:00:00+00:00",
        "requested_by": "check_contract --estate (constructed from the record, not produced by the radar)",
    }
    if record.get("assets"):
        band = str((record["assets"][0] or {}).get("band") or "")
        doc["band"] = band or None
    if len(concrete) > 1:
        # Which host a run is pointed at is a decision the record does not make. The pick below is the least arbitrary
        # one available: the registrable domain the record names most often, then the shortest host, then alphabetical.
        tally = {}
        for h in concrete:
            tally[domain_of(h)] = tally.get(domain_of(h), 0) + 1
        doc["target"] = sorted(concrete, key=lambda h: (-tally[domain_of(h)], len(h), h))[0]
        doc["note"] = ("the record names %d concrete hosts (%s...) and does not say which one a run is pointed at, so "
                       "this target is this checker's pick and not the radar's" % (len(concrete), ", ".join(concrete[:3])))
    return doc


def check_estate(bt, bbci, class_map):
    """Every real artefact the estate has on disk, checked against the contract it is supposed to meet."""
    out = {"recon-request": [], "recon-output": [], "hunt-queue": [], "hunt-plan": []}
    if bt:
        for record_path in sorted(glob.glob(os.path.join(bt, "programmes", "*", "scope.json"))):
            doc = candidate_request(record_path, bt)
            schema = load_schema("recon-request")
            errs = validate(doc, schema, schema)
            if not doc["target"]:
                errs.append("$.target: the record names no concrete host, only wildcards, so a person has to "
                            "choose the name the run is pointed at")
            out["recon-request"].append((doc["record"]["path"], errs))
        for recon in sorted(glob.glob(os.path.join(bt, "programmes", "*", "recon", "extracted"))):
            errs, notes = check_recon_output(recon)
            out["recon-output"].append((os.path.relpath(recon, bt), errs, notes))
    if bbci:
        # measurements/fixtures holds real run output despite the name (its README says so), so only tests/ is
        # skipped: the bad fixture in this repository is not an estate artefact.
        found = sorted(glob.glob(os.path.join(bbci, "**", "*.hunt-queue.jsonl"), recursive=True)) + \
            sorted(glob.glob(os.path.join(bbci, "evidence", "analysis-stage", "*queue.jsonl")))
        for queue in [q for q in found if os.sep + "tests" + os.sep not in q]:
            errs, notes, rows = check_hunt_queue(queue, class_map)
            out["hunt-queue"].append((os.path.relpath(queue, bbci), errs, notes, len(rows)))
        for plan in sorted(glob.glob(os.path.join(bbci, "**", "*plan*.json"), recursive=True)):
            if os.sep + "tests" + os.sep in plan:
                continue
            try:
                doc = json.load(open(plan, encoding="utf-8"))
            except ValueError:
                continue
            if doc.get("schema") != "bounty-targets.hunt-plan.v1":
                continue
            errs, notes = check_hunt_plan(plan)
            out["hunt-plan"].append((os.path.relpath(plan, bbci), errs, notes))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check one artefact, a whole chain, or everything the estate has.")
    ap.add_argument("--contract", choices=sorted(CONTRACTS) + ["chain"])
    ap.add_argument("--path", help="the artefact: a file for the three documents, a directory for recon-output")
    ap.add_argument("--repo", default=".", help="the checkout a recon-request's record path resolves under")
    ap.add_argument("--class-map", help="method/class-map.json; adds the queue->plan reachability note")
    ap.add_argument("--queue", help="for --contract hunt-plan or chain: the queue the plan cites")
    ap.add_argument("--plan", help="for --contract chain")
    ap.add_argument("--request", help="for --contract chain")
    ap.add_argument("--recon", help="for --contract chain")
    ap.add_argument("--estate", action="store_true", help="check every real artefact under the two checkouts")
    ap.add_argument("--bounty-targets", help="the bounty-targets checkout, for --estate")
    ap.add_argument("--bugbountyci", help="the BugBountyCI checkout, for --estate (default: this one)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    if a.estate:
        result = check_estate(a.bounty_targets, a.bugbountyci or ROOT, a.class_map)
        if a.json:
            print(json.dumps(result, indent=1, default=str))
            return 0
        for name, rows in result.items():
            bad = [r for r in rows if r[1]]
            print("%-14s %3d checked, %3d refused" % (name, len(rows), len(bad)))
            for row in rows:
                print("   %-58s %s" % (row[0], "PASS" if not row[1] else "REFUSED: " + row[1][0][:110]))
                for note in (row[2] if len(row) > 2 else []):
                    print("      note: %s" % note[:150])
        return 0

    if a.contract == "chain":
        report, failed = check_chain(a)
        for name, errs in report:
            print("%-14s %s" % (name, "PASS" if not errs else "REFUSED"))
            for e in errs:
                print("   " + e)
        if failed:
            print("the chain breaks at %s" % failed)
            return 1
        print("the chain holds: request -> recon -> queue -> plan")
        return 0

    if not a.contract or not a.path:
        ap.error("--contract and --path are required (or --estate)")
    try:
        if a.contract == "recon-request":
            errs, notes = check_recon_request(a.path, a.repo)
        elif a.contract == "recon-output":
            errs, notes = check_recon_output(a.path)
        elif a.contract == "hunt-queue":
            errs, notes, _ = check_hunt_queue(a.path, a.class_map)
        else:
            errs, notes = check_hunt_plan(a.path, a.queue)
    except (OSError, ValueError) as exc:
        print("check_contract: cannot run: %s" % exc, file=sys.stderr)
        return 2
    if a.json:
        print(json.dumps({"contract": a.contract, "path": a.path, "pass": not errs, "errors": errs,
                          "notes": notes}, indent=1))
        return 0 if not errs else 1
    print("%s %s: %s" % (a.contract, a.path, "PASS" if not errs else "REFUSED"))
    for e in errs:
        print("   " + e)
    for n in notes:
        print("   note: " + n)
    return 0 if not errs else 1


if __name__ == "__main__":
    sys.exit(main())
