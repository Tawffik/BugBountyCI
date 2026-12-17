#!/usr/bin/env python3
"""param_surface - the parameter list as a source, and what a bare parameter name can honestly support.

`scripts/analyse_recon.py` reads thirteen recon kinds and not this one, so a run that found 469 parameters queued none of
them. This is the missing source: it reads a run's parameter file and writes queue rows in the shape the fixtures in
`measurements/fixtures/` use (`asset`, `what`, `exposes`, `why`, `class`, `instrument`, `citation`, `state`, `rank`,
`score`, `kind`), so a row from here can be checked against a row from the stage.

**The rule it exists for.** A parameter *name* is not a surface. `[passive] lang` says a parameter exists and says
nothing about the host it was found on, the route, the value, or what the value reaches - and the queue's first field is
`asset`. A row cannot cite a host from a line that has none, so a name on its own becomes a `NOT MEASURED` row that names
what is missing, never a row a hunt can plan from. Classifying `redirect_url` as a fetch parameter because of its spelling
is convention, and convention is how a queue fills with rows nobody can run.

What the file must carry for a plannable row: the asset, the parameter, and the observed value. From those, a value that
is itself a URL or a host makes a `fetch parameter` row (ssrf) without any guessing: the request writes the value, and
whether the server fetches it is what the falsifier then measures. An `interpreter sink` row is **not** decidable from
this input at all: a value that reaches SQL, a command or a template is read from the response, and the parameter file
carries no response. Those rows stay NOT MEASURED with that sentence in `why`.

    python3 scripts/param_surface.py --params <run>/targeted/arjun_params.txt --out /tmp/params-queue.jsonl
    python3 scripts/param_surface.py --selftest
"""
import argparse
import json
import re
import sys

URLISH = re.compile(r"^(?:https?|wss?)://", re.I)
HOSTISH = re.compile(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}(?::\d+)?$", re.I)
# A parameter *name* shaped like an address consumer. It is not evidence, which is why a row built on it is a
# hypothesis and not an actionable row: the name proposes the test, the falsifier closes it.
ADDRESS_NAME = re.compile(r"(url|uri|next|redirect|return|callback|\bcb\b|continue|dest|target|link|host|domain|webhook|proxy|fetch|src)", re.I)
HYPOTHESIS_CAP_PER_HOST = 5
TAGGED = re.compile(r"^\[([a-z0-9_-]+)\]\s+(\S.*)$", re.I)


def parse_jsonl(path):
    """One dict per row of a `passive_params.jsonl`: {url, host, route, param, source_file}.

    The upstream fix (2026-12-16) writes the parameter joined to the request it was found on, which is the field this
    source was missing. The value is read from the row's own `url` query, because a row that names a parameter and not
    its value still cannot decide whether the value is an address.
    """
    rows = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for number, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            url = str(rec.get("url") or "")
            param = str(rec.get("param") or "")
            if not param:
                continue
            value = None
            if "?" in url:
                for pair in url.split("?", 1)[1].split("&"):
                    name, _, val = pair.partition("=")
                    if name == param:
                        value = val or None
                        break
            asset = str(rec.get("host") or "")
            if not asset and url:
                asset = url.split("://", 1)[-1].split("/")[0]
            rows.append({"param": param, "asset": ("https://" + asset) if asset else None, "value": value,
                         "source": str(rec.get("source_file") or "jsonl"), "line": number,
                         "route": str(rec.get("route") or "")})
    return rows


def parse(path):
    """One dict per line: {param, asset, value, source, line}. asset and value are None when the line has neither."""
    rows = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for number, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            tagged = TAGGED.match(line)
            if tagged:
                rows.append({"param": tagged.group(2).split()[0], "asset": None, "value": None,
                             "source": tagged.group(1).lower(), "line": number})
                continue
            if URLISH.match(line) or ("?" in line and "=" in line):
                base, _, query = line.partition("?")
                for pair in query.split("&"):
                    name, _, value = pair.partition("=")
                    if name:
                        rows.append({"param": name, "asset": base or None, "value": value or None,
                                     "source": "request", "line": number})
                continue
            rows.append({"param": line.split()[0], "asset": None, "value": None, "source": "bare", "line": number})
    return rows


def hypothesis_row(rec, relpath, n, cap):
    """A name-only row: a test to spend one request on, never a finding, and never counted with the actionable rows."""
    cite = "%s:%d" % (relpath, rec["line"])
    return {"asset": rec["asset"], "what": "parameter %r is named like an address consumer (name only)" % rec["param"],
            "exposes": "nothing yet - the name proposes a test and the test decides",
            "why": "name-only hypothesis %d of at most %d planned for this host: send an address as this parameter's "
                   "value and read whether the server fetches it. Not a finding; one request, then the falsifier closes "
                   "or opens it" % (n, cap),
            "class": "ssrf", "instrument": "manual request: send an address as this parameter's value",
            "citation": cite, "state": "hypothesis", "rank": 30, "score": 30, "kind": "fetch_parameter"}


def row_for(rec, relpath):
    """The queue row this record supports, or a NOT MEASURED row naming the field it is missing."""
    cite = "%s:%d" % (relpath, rec["line"])
    if not rec["asset"]:
        return {"asset": "-", "what": "parameter %r" % rec["param"], "exposes": "unknown",
                "why": "the file names the parameter and not the asset it was found on, so a row cannot cite a host and "
                       "nothing can be planned from it; needs the request the parameter was found on",
                "class": "none", "instrument": "none", "citation": cite, "state": "NOT MEASURED",
                "rank": 0, "score": 0, "kind": "parameter"}
    if rec["value"] and (URLISH.match(rec["value"]) or HOSTISH.match(rec["value"])):
        return {"asset": rec["asset"], "what": "parameter %r carries a URL or host" % rec["param"],
                "exposes": "a server-side fetch of an address the caller chooses, if the server follows it",
                "why": "the observed value is itself an address, so the request that writes it is the test; the "
                       "falsifier measures whether the server fetches it",
                "class": "ssrf", "instrument": "manual request with the observed value", "citation": cite,
                "state": "actionable", "rank": 40, "score": 40, "kind": "fetch_parameter"}
    return {"asset": rec["asset"], "what": "parameter %r with a value that is not an address" % rec["param"],
            "exposes": "unknown until the response is read: a sink is measured from what comes back, not from a name",
            "why": "an interpreter sink is decided from the response to a crafted value, and this input carries no "
                   "response; needs the request and its response before it can be planned",
            "class": "none", "instrument": "none", "citation": cite, "state": "NOT MEASURED",
            "rank": 0, "score": 0, "kind": "parameter"}


def selftest():
    import os, tempfile
    ok = True
    jroot = tempfile.mkdtemp(prefix="param-joined-")
    joined = os.path.join(jroot, "joined.jsonl")
    open(joined, "w").write(
        '{"url": "https://api.example/api/v2/basesites?fields=x&lang=en&curr=USD", "host": "api.example", '
        '"route": "/api/v2/basesites", "param": "fields", "source_file": "urls/priority_query_urls.txt"}\n'
        '{"url": "https://api.example/api/v2/basesites?next=https://evil.example/", "host": "api.example", '
        '"route": "/api/v2/basesites", "param": "next", "source_file": "urls/priority_query_urls.txt"}\n')
    jrows = [row_for(r, "joined.jsonl") for r in parse_jsonl(joined)]
    jact = [r for r in jrows if r["state"] == "actionable"]
    good = len(jrows) == 2 and len(jact) == 1 and jact[0]["kind"] == "fetch_parameter"
    ok = ok and good
    print("  %s  a joined row with a plain value opens nothing, the same row with an address opens ssrf: "
          "rows=%d, actionable=%d" % ("PASS" if good else "FAIL", len(jrows), len(jact)))
    os.remove(joined)
    os.rmdir(jroot)
    # The fourth state, and its cap: a name-shaped parameter with a host and a route becomes a hypothesis, never an
    # actionable row, and one host never gets more than the cap.
    hroot = tempfile.mkdtemp(prefix="param-hyp-")
    hyp = os.path.join(hroot, "hyp.jsonl")
    with open(hyp, "w") as fh:
        for i in range(7):
            fh.write(json.dumps({"url": "https://api.example/x?nextitemmodordre=%d" % i, "host": "api.example",
                                 "route": "/x", "param": "nextitemmodordre%d" % i}) + "\n")
    hr = main(["--params", hyp, "--out", os.path.join(hroot, "hyp.out")])
    states = [json.loads(l)["state"] for l in open(os.path.join(hroot, "hyp.out"))]
    good = hr == 0 and states.count("hypothesis") == HYPOTHESIS_CAP_PER_HOST and states.count("actionable") == 0
    ok = ok and good
    print("  %s  a name-shaped parameter with a route is a hypothesis, capped at %d per host: hypothesis=%d, "
          "actionable=%d" % ("PASS" if good else "FAIL", HYPOTHESIS_CAP_PER_HOST,
                             states.count("hypothesis"), states.count("actionable")))
    cases = [
        ("a bare name cannot cite a host", "[passive] lang\n", 0, 1),
        ("a name and a plain value still cannot decide a sink", "https://h.example/x?q=1\n", 0, 1),
        ("a value that is an address makes a fetch row", "https://h.example/x?next=https://evil.example/\n", 1, 0),
        ("a value that is a host makes a fetch row", "https://h.example/x?cb=evil.example\n", 1, 0),
        ("blank lines and comments are not records", "\n# note\n\n", 0, 0),
    ]
    root = tempfile.mkdtemp(prefix="param-surface-")
    try:
        for label, body, want_actionable, want_not_measured in cases:
            path = os.path.join(root, "p.txt")
            open(path, "w").write(body)
            rows = [row_for(r, "p.txt") for r in parse(path)]
            a = sum(1 for r in rows if r["state"] == "actionable")
            n = sum(1 for r in rows if r["state"] == "NOT MEASURED")
            good = a == want_actionable and n == want_not_measured
            ok = ok and good
            print("  %s  %s: actionable=%d (want %d), NOT MEASURED=%d (want %d)"
                  % ("PASS" if good else "FAIL", label, a, want_actionable, n, want_not_measured))
    finally:
        import shutil
        shutil.rmtree(root, ignore_errors=True)
    print("param_surface: %s" % ("all cases hold" if ok else "a case did not hold"))
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--params")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)
    if a.selftest:
        return selftest()
    if not a.params:
        ap.error("--params is required unless --selftest")
    import os
    rel = os.path.basename(a.params)
    parsed = parse_jsonl(a.params) if a.params.endswith(".jsonl") else parse(a.params)
    rows, planned = [], {}
    for rec in parsed:
        row = row_for(rec, rel)
        # The fourth state: a route and a host, a name shaped like an address consumer, and the falsifier above. Capped
        # per host, and the cap is written into the row so a reader can see why the queue stopped proposing.
        if (row["state"] == "NOT MEASURED" and rec.get("asset") and rec.get("route")
                and ADDRESS_NAME.search(rec["param"])):
            host = rec["asset"]
            planned[host] = planned.get(host, 0) + 1
            if planned[host] <= HYPOTHESIS_CAP_PER_HOST:
                row = hypothesis_row(rec, rel, planned[host], HYPOTHESIS_CAP_PER_HOST)
            else:
                row["why"] = ("a name-only lead past the cap of %d per host; %r is the %dth on %s and the queue does not "
                              "propose more than %d tests for one host"
                              % (HYPOTHESIS_CAP_PER_HOST, rec["param"], planned[host], host,
                                 HYPOTHESIS_CAP_PER_HOST))
        rows.append(row)
    out = a.out or "-"
    stream = sys.stdout if out == "-" else open(out, "w", encoding="utf-8")
    for r in rows:
        stream.write(json.dumps(r, sort_keys=True) + "\n")
    if stream is not sys.stdout:
        stream.close()
    act = sum(1 for r in rows if r["state"] == "actionable")
    hyp = sum(1 for r in rows if r["state"] == "hypothesis")
    print("param_surface: %d record(s), %d actionable, %d hypothesis, %d NOT MEASURED - hypotheses are tests, not "
          "findings, and are never added to the actionable count" % (len(rows), act, hyp, len(rows) - act - hyp),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
