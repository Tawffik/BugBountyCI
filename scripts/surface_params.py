#!/usr/bin/env python3
"""surface_params - the stage the queue was starving for: what a surface will actually let you vary.

Measured 2026-12-16: across five analysis queues there was exactly one in-scope row carrying a query string, one queue's
rank 1 was a line of tool output, and another's was a bare path with no host. The queues were not mis-ranked, they were
starved. The recon collected hosts, endpoints and files; it collected almost no parameters, no form fields, no JSON body
shapes and no identifiers, and every class that pays needs at least one of those.

This reads raw bytes a fetch produced - an HTML page, a JavaScript bundle, a JSON response - and emits one row per
thing that can be varied, with its source file and line. The output is a count, and the count is the verdict: a host
whose pages yield nothing is not huntable and the hunt should move on rather than spend an hour proving it.

    python3 scripts/surface_params.py --out /tmp/surface page.html bundle.js api.json
    python3 scripts/surface_params.py --counts-only /tmp/surface.jsonl
"""
import argparse
import json
import os
import re
import sys

# What a parameter's name suggests it accepts. The hint is a guess from the name and is labelled as one; the hunt's
# class map decides what to do with it.
HINTS = (
    ("url", re.compile(r"(?i)(url|uri|link|redirect|next|return|callback|target|dest|host|domain|endpoint|webhook|"
                       r"proxy|fetch|src|image|avatar|file|path|doc|template|load|include)")),
    ("identifier", re.compile(r"(?i)(^id$|_id$|id$|uuid|guid|token|key|ref|slug|user|account|tenant|order|invoice|"
                              r"cart|booking|appointment|patient|store|org)")),
    ("amount", re.compile(r"(?i)(amount|price|total|qty|quantity|discount|coupon|credit|balance|cost)")),
)

QUERY = re.compile(r"[?&]([A-Za-z_][A-Za-z0-9_\[\].-]{0,40})=([^&'\"\s<>]{0,80})")
FORM = re.compile(r"<input[^>]*\bname=[\"']([^\"']{1,60})[\"'][^>]*>", re.I)
TEXTAREA = re.compile(r"<textarea[^>]*\bname=[\"']([^\"']{1,60})[\"']", re.I)
SELECT = re.compile(r"<select[^>]*\bname=[\"']([^\"']{1,60})[\"']", re.I)
JSONKEY = re.compile(r"[\"']([A-Za-z_][A-Za-z0-9_-]{1,40})[\"']\s*:")
PATHID = re.compile(r"(?:^|[\"'`(])(/[A-Za-z0-9_./-]{1,80}/(?:\$\{[A-Za-z0-9_.-]+\}|:\w+|\{[A-Za-z0-9_.-]+\}|[0-9a-f]{8,}|\d{1,12}))(?:[/\"'`?)]|$)")
FETCHCALL = re.compile(r"(?:fetch|axios\.(?:get|post|put|patch|delete)|\\$\.(?:get|post|ajax))\s*\(\s*[\"'`]([^\"'`]{2,200})")


def hint(name):
    for label, rx in HINTS:
        if rx.search(name):
            return label
    return "unknown"


def scan(path, rows):
    try:
        raw = open(path, "rb").read()
    except OSError as exc:
        return "could not read %s (%s)" % (path, exc)
    text = raw.decode("utf-8", "replace")
    seen = set()
    for n, line in enumerate(text.splitlines(), 1):
        for name, value in QUERY.findall(line):
            key = ("query", name, n)
            if key in seen:
                continue
            seen.add(key)
            rows.append({"kind": "query", "name": name, "hint": hint(name), "sample": value[:40],
                         "source": "%s:%d" % (path, n)})
        for rx, kind in ((FORM, "form_field"), (TEXTAREA, "form_field"), (SELECT, "form_field")):
            for name in rx.findall(line):
                key = (kind, name, n)
                if key in seen:
                    continue
                seen.add(key)
                rows.append({"kind": kind, "name": name, "hint": hint(name), "sample": "",
                             "source": "%s:%d" % (path, n)})
        if path.endswith((".js", ".json")) or "{" in line:
            for name in JSONKEY.findall(line):
                key = ("json_key", name, n)
                if key in seen:
                    continue
                seen.add(key)
                rows.append({"kind": "json_key", "name": name, "hint": hint(name), "sample": "",
                             "source": "%s:%d" % (path, n)})
        for m in PATHID.finditer(line):
            key = ("path_identifier", m.group(1), n)
            if key in seen:
                continue
            seen.add(key)
            rows.append({"kind": "path_identifier", "name": m.group(1), "hint": "identifier", "sample": "",
                         "source": "%s:%d" % (path, n)})
        for m in FETCHCALL.finditer(line):
            key = ("fetch_target", m.group(1), n)
            if key in seen:
                continue
            seen.add(key)
            rows.append({"kind": "fetch_target", "name": m.group(1)[:80], "hint": hint(m.group(1)), "sample": "",
                         "source": "%s:%d" % (path, n)})
    return None


def test_url(row, base):
    """The request that would test this parameter, built from the page it was found on."""
    if not base:
        return None
    name = row["name"]
    if row["kind"] == "query":
        sep = "&" if "?" in base else "?"
        return "%s%s%s=bb42canary" % (base.split("#")[0], sep, name)
    if row["kind"] == "path_identifier":
        return base.replace(name, "bb42canary") if name in base else None
    if row["kind"] in ("form_field", "json_key"):
        return "POST %s" % base
    return None


def counts(rows):
    out = {"total": len(rows)}
    for label in ("query", "form_field", "json_key", "path_identifier", "fetch_target"):
        out[label] = sum(1 for r in rows if r["kind"] == label)
    for label in ("url", "identifier", "amount", "unknown"):
        out["hint_" + label] = sum(1 for r in rows if r["hint"] == label)
    out["with_test_url"] = sum(1 for r in rows if r.get("test_url"))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description="What a surface lets you vary, counted.")
    ap.add_argument("--out", required=True, help="output prefix; writes <out>.jsonl and <out>.counts.json")
    ap.add_argument("--counts-only", help="print the counts for an existing jsonl and exit")
    ap.add_argument("--base-url", help="the URL the input was fetched from, so each row can carry a test URL")
    ap.add_argument("--urls-out", help="write the test URLs, one per line, to this file")
    ap.add_argument("files", nargs="*")
    a = ap.parse_args(argv)
    if a.counts_only:
        rows = [json.loads(l) for l in open(a.counts_only) if l.strip()]
        print(json.dumps(counts(rows), indent=1))
        return 0
    if not a.files:
        print("surface_params: no input files", file=sys.stderr)
        return 1
    rows, problems = [], []
    for f in a.files:
        if not os.path.isfile(f):
            problems.append("%s does not exist" % f)
            continue
        p = scan(f, rows)
        if p:
            problems.append(p)
    if problems:
        print("surface_params: " + "; ".join(problems), file=sys.stderr)
    with open(a.out + ".jsonl", "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    if a.base_url:
        for r in rows:
            r["test_url"] = test_url(r, a.base_url)
        with open(a.out + ".jsonl", "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
        if a.urls_out:
            with open(a.urls_out, "w", encoding="utf-8") as fh:
                for u in sorted({r["test_url"] for r in rows if r.get("test_url")}):
                    fh.write(u + "\n")
    c = counts(rows)
    json.dump(c, open(a.out + ".counts.json", "w"), indent=1)
    print(json.dumps(c, indent=1))
    if c["total"] == 0:
        print("surface_params: EMPTY - this input carries nothing to vary, and an empty surface is not a huntable one",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
