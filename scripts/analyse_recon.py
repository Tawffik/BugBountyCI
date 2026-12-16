#!/usr/bin/env python3
"""analyse_recon - the stage between recon and the hunt: one ordered queue, a reason per row, a citation per row.

The defect this exists for, measured 2026-12-16: a real recon run on doctolib.fr wrote 92 files across thirteen kinds
into `programmes/doctolib/recon/extracted/`, and the hunt never read one of them. `grep -nE 'estate/|programmes/'` in
the hunter workflow returns zero lines; the hunt starts from the authority seed and rediscovers. So the recon measured
things nobody acted on, and the hunt spent its time measuring them again.

This reads the recon directory and writes one ordered queue - `hunt-queue.jsonl` and `HUNT-QUEUE.md` - where every row
carries:

  asset       what it is about, resolved to a host or URL
  what        what the recon measured, in the recon's own terms
  exposes     what that would give an attacker if it is real
  why         why it is worth hunting now, or why it is not
  class       which of the harness's classes it aims at
  instrument  which stage would act on it
  citation    the file and line (or JSON index) it came from
  state       actionable | observed only | NOT MEASURED

Three rules, and they are the reason this is a stage rather than a summary:

1. Every row cites its source. A row with no citation is not in the queue.
2. It does not re-derive what the recon already measured. A host the recon found live is carried as live; nothing
   here re-probes anything.
3. An instrument that failed is recorded as NOT MEASURED, never as "nothing found". `dorking` and `github_exposure`
   wrote `provider_status: ERROR` on this run: that is a hole in the recon, and a queue that showed it as zero
   candidates would be lying by omission.

    python3 scripts/analyse_recon.py --recon programmes/doctolib/recon/extracted --target doctolib.fr --out /tmp/queue
"""
import argparse
import json
import os
import re
import sys

CLASS = {
    "secret_review": ("information disclosure - secrets in client code", "secrets review, then manual confirmation"),
    "origin": ("origin exposure / WAF bypass", "direct-to-origin probe"),
    "cloud": ("cloud storage misconfiguration", "read-only object probe"),
    "cors": ("CORS misconfiguration", "manual preflight check"),
    "sensitive_file": ("source exposure", "codeaudit (white-box) once cloned"),
    "access_control": ("access control", "manual differential request"),
    "js": ("endpoint inventory", "manual request with the discovered parameters"),
    "graphql": ("endpoint inventory", "manual request with the operation's own document"),
    "info_disclosure": ("information disclosure", "manual request"),
    "live_host": ("attack surface", "nuclei / manual"),
}
BASE = {"secret_review": 70, "origin": 40, "cloud": 55, "cors": 60, "sensitive_file": 75,
        "access_control": 80, "js": 25, "graphql": 45, "info_disclosure": 50, "live_host": 10}


def rel(root, p):
    return os.path.relpath(p, root)


def lines_of(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read().splitlines()


TAG = re.compile(r"^\[([A-Z0-9_ -]{2,20})\]\s*")


ID_ARG = re.compile(r"\$(\w+)\s*:\s*ID!?", re.I)
FIELD_TAKES_ARG = re.compile(r"(\w+)\s*\(\s*\w+\s*:\s*\$(\w+)\s*\)")


def derive_graphql_class(document):
    """(class, derivation) for an operation, or (None, why it cannot be derived).

    A class label with no derivation is the same defect as a receipt with no skill: a green tick over a judgement nobody
    can check. So the class an operation joins is derived from its own document, and the derivation travels on the row -
    which argument, which field takes it, and the sentence that says why that is an access-control read.
    """
    doc = str(document or "")
    m = ID_ARG.search(doc)
    if not m:
        return None, "the document declares no ID argument, so nothing names an object to read"
    var = m.group(1)
    takes = [f for f in FIELD_TAKES_ARG.finditer(doc) if f.group(2) == var]
    if not takes:
        return None, ("the document declares $%s as an ID and no field takes it, so no object is read by that id"
                      % var)
    return "access control", {
        "argument": "$%s" % var,
        "field": takes[0].group(1),
        "document": doc.strip(),
        "rule": "a query that reads an object by an ID argument returns per-object data, so a second identity reading "
                "the same id is the differential this class tests",
    }


def row(rows, **kw):
    # An asset field is for an asset. A source that decorates its line with a tag - "[BACKUP] https://..." - used to
    # put the tag in `asset`, and a request built from that field was malformed the first time it was sent. The tag
    # moves to `what` and `tags`; `asset` stays something a request can be built from.
    cls = kw.get("kind", "live_host")
    m = TAG.match(str(kw.get("asset") or ""))
    if m:
        kw["tags"] = [m.group(1)]
        kw["asset"] = str(kw["asset"])[m.end():].strip()
        kw["what"] = "[%s] %s" % (m.group(1), kw.get("what") or "")
    cls_name, instrument = CLASS.get(cls, CLASS["live_host"])
    kw.setdefault("class", cls_name)
    kw.setdefault("instrument", instrument)
    kw.setdefault("state", "actionable")
    kw.setdefault("score", BASE.get(cls, 10))
    rows.append(kw)


def analyse(root, target):
    rows, notes = [], []
    p = lambda *a: os.path.join(root, *a)

    # 1. the recon's own exposure queue - already ranked, and the hunt has never seen it
    eq = p("triage", "exposure_queue.json")
    if os.path.isfile(eq):
        doc = json.load(open(eq, encoding="utf-8"))
        for i, it in enumerate(doc.get("items") or []):
            kind = it.get("kind") if it.get("kind") in CLASS else "info_disclosure"
            row(rows, kind=kind,
                asset=it.get("path") or it.get("source_file") or "",
                what="%s (%s)" % (it.get("kind"), it.get("detail") or "no detail"),
                exposes="a value the recon classified %s at score %s" % (it.get("classification"), it.get("score")),
                why="the recon ranked it and nothing has read it; redacted as %r" % (it.get("redacted") or "")[:60],
                score=int(it.get("score") or BASE.get(kind, 10)),
                citation="%s#items[%d]" % (rel(root, eq), i))
        notes.append("exposure_queue: %d item(s), all carried" % len(doc.get("items") or []))

    # 2. leads
    lj = p("triage", "leads.jsonl")
    if os.path.isfile(lj):
        for n, line in enumerate(lines_of(lj), 1):
            if not line.strip():
                continue
            try:
                lead = json.loads(line)
            except ValueError:
                continue
            row(rows, kind="origin" if "origin" in str(lead.get("source", "")).lower() else "info_disclosure",
                asset=re.sub(r"^\[[^\]]+\]\s*", "", str(lead.get("evidence", "")))[:80],
                what=lead.get("type") or "lead",
                exposes="severity %s, status %s, confidence %s" % (lead.get("severity"), lead.get("status"),
                                                                  lead.get("confidence")),
                why="the recon recorded it and marked it %s" % ("never auto-confirmed" if lead.get("never_auto_confirmed")
                                                               else "for validation"),
                score=45 if str(lead.get("severity")) == "info" else 65,
                citation="%s:%d" % (rel(root, lj), n))

    # 3. cloud exposure findings
    ce = p("detection", "cloud_exposure_findings.jsonl")
    if os.path.isfile(ce):
        for n, line in enumerate(lines_of(ce), 1):
            if not line.strip():
                continue
            try:
                f = json.loads(line)
            except ValueError:
                continue
            row(rows, kind="cloud", asset=f.get("asset_normalized") or f.get("host") or "",
                what="provider hypothesis %s, confidence %s" % (f.get("provider_hypothesis"), f.get("confidence")),
                exposes="objects in a bucket named after the target",
                why="disposition %s, execution %s, signed url observed %s" % (
                    f.get("final_disposition"), f.get("execution_status"), f.get("signed_url_observed")),
                score=60 if float(f.get("confidence") or 0) >= 0.5 else 45,
                citation="%s:%d" % (rel(root, ce), n))

    # 4. the access-control preview - the only place the recon ranked by response change
    hp = p("detection", "hunter_queue_preview.txt")
    if os.path.isfile(hp):
        for n, line in enumerate(lines_of(hp), 1):
            # The preview carries four tags and this read three. `[LEAD]` is the producer saying the response
            # changed and did not carry structured or sensitive content; measured 2026-12-16, dropping it lost 108
            # entries across the four runs that otherwise pass (doctolib 19, ably 35, aiven 53, cloudinary 1) with
            # no note anywhere. It is carried now, ranked below MEDIUM_SIGNAL because the producer said why.
            m = re.match(r"\s*\[(HIGH_SIGNAL|MEDIUM_SIGNAL|LOW_SIGNAL|LEAD)\]\s+(\S+)", line)
            if m:
                tag = m.group(1)
                if tag == "LEAD":
                    why = ("the recon's own shortlist kept it a LEAD: the response changed but carried no structured "
                           "or sensitive content, so it is a signal and not a vulnerability")
                    score = 45
                else:
                    why = ("the recon's own shortlist ranked it %s; a changed response is a signal, not a "
                           "vulnerability" % tag)
                    score = 85 if tag == "HIGH_SIGNAL" else 60
                row(rows, kind="access_control", asset=m.group(2),
                    what="%s in the access-control preview" % tag,
                    exposes="a response that changed with the request shape",
                    why=why, score=score,
                    citation="%s:%d" % (rel(root, hp), n))

    # 5. sensitive files
    sf = p("urls", "sensitive_files.txt")
    if os.path.isfile(sf):
        for n, line in enumerate(lines_of(sf), 1):
            u = line.strip()
            if u.startswith("http"):
                row(rows, kind="sensitive_file", asset=u,
                    what="a URL the recon classed as a sensitive file",
                    exposes="a public git repository carries the source and its history"
                            if u.endswith(".git") else "whatever the file holds",
                    why="reachable and named by the recon; read it before deciding",
                    score=75, citation="%s:%d" % (rel(root, sf), n))

    # 6. CORS
    co = p("cors", "vulnerable.txt")
    if os.path.isfile(co):
        for n, line in enumerate(lines_of(co), 1):
            if line.strip():
                row(rows, kind="cors", asset=line.strip()[:120],
                    what="CORS finding from the recon's own probe",
                    exposes="cross-origin reads of authenticated responses",
                    why="the probe called it vulnerable; confirm the reflection by hand",
                    score=60, citation="%s:%d" % (rel(root, co), n))

    # 7. cloud origin discovery
    for name in ("cloudfail.txt", "cloakquest.txt"):
        cp = p("cloud", name)
        if os.path.isfile(cp):
            found = 0
            for n, line in enumerate(lines_of(cp), 1):
                m = re.search(r"Real IP Address of (\S+): (\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    found += 1
                    row(rows, kind="origin", asset=m.group(1),
                        what="real origin IP %s found by %s" % (m.group(2), name.replace(".txt", "")),
                        exposes="the host behind the WAF, reachable directly",
                        why="signals only: a direct IP is not a confirmed bypass, and the recon said so",
                        score=50, citation="%s:%d" % (rel(root, cp), n))
            # An instrument that wrote a file and yielded nothing is a hole, not a negative result. Measured
            # 2026-12-16: cloudfail writes its log of fetching Cloudflare's ranges, the reader looks for a phrase that
            # log never carries, and the branch produced 0 rows on all four runs that have the file, in silence.
            if not found:
                row(rows, kind="origin", asset="%s (whole instrument)" % name.replace(".txt", ""),
                    what="%s wrote %d line(s) and none carries an origin address"
                         % (name.replace(".txt", ""), len([l for l in lines_of(cp) if l.strip()])),
                    exposes="nothing measured: this is a hole in the recon, not a negative result",
                    why="NOT MEASURED - the file the recon wrote carries no line this reader can read as an origin "
                        "address, so the branch that would have produced rows produced none and said nothing",
                    score=0, state="NOT MEASURED", citation="%s#lines" % rel(root, cp))
                notes.append("%s: %d line(s), no origin address in any of them -> recorded NOT MEASURED"
                             % (name, len([l for l in lines_of(cp) if l.strip()])))

    # 8. js endpoints, with the junk the extractor also wrote
    js = p("js", "endpoints.txt")
    junk = 0
    if os.path.isfile(js):
        for n, line in enumerate(lines_of(js), 1):
            s = line.strip()
            if not s:
                continue
            if not re.match(r"^(https?://|/[A-Za-z0-9_.~%{}/-]+)", s) or re.search(r"[\s]", s):
                junk += 1
                continue
            row(rows, kind="js", asset=s[:160], what="an endpoint string from the JavaScript",
                exposes="a request path worth a shaped request",
                why="extracted from client code; needs its parameters before it means anything",
                score=25, citation="%s:%d" % (rel(root, js), n))
        if junk:
            notes.append("js/endpoints.txt: %d line(s) are not endpoints (font/PDF stream fragments) and were dropped, "
                         "which is a defect in the extractor rather than in the target" % junk)

    # 8b. GraphQL operations - one row per operation, never one row for the endpoint
    # A GraphQL subject is operations, not paths. `bin/crawl.py --graphql-rows` already writes one inventory row per
    # operation with the document to send; this stage used to drop that field, so a `/graphql` row planned a bodyless
    # POST that answered and measured nothing. The document travels on the row now, and a mutation is recorded and not
    # sent: a mutation writes, and the sweep measures reads.
    # The producer writes `<results>/graphql/01b-inventory.json` (scripts/graphql_inventory.py) and the harness writes
    # `<run>/01b-inventory.json` (bin/crawl.py). This read the root of the directory it was handed and nothing else, so
    # on every real run it found no inventory at all and the operation branch produced no rows in silence - measured
    # 2026-12-16: 01b-inventory.json absent from all 8 real recon directories, while the harness's own lab runs hold
    # six of them, one with nine operation rows. Both places are read now.
    inv = p("01b-inventory.json")
    if not os.path.isfile(inv) and os.path.isfile(p("graphql", "01b-inventory.json")):
        inv = p("graphql", "01b-inventory.json")
    elif not os.path.isfile(inv):
        notes.append("GraphQL: no 01b-inventory.json at the root of the recon directory or under graphql/, so no "
                     "operation row was carried and this is a hole rather than a zero")
    if os.path.isfile(inv):
        try:
            idoc = json.load(open(inv, encoding="utf-8"))
        except ValueError:
            idoc = {}
        base = str(idoc.get("base") or "").rstrip("/")
        gops = [(i, r) for i, r in enumerate(idoc.get("rows") or [])
                if isinstance(r, dict) and isinstance(r.get("graphql_operation"), dict)]
        for i, r in gops:
            op = r["graphql_operation"]
            path = str(r.get("path") or "/graphql")
            asset = (base + path) if base and path.startswith("/") else (path or base)
            name = op.get("name") or "(unnamed)"
            kind_ = str(op.get("kind") or "query").lower()
            doc = str(op.get("document") or "")
            citation = "%s:rows[%d]" % (rel(root, inv), i)
            opmeta = {"name": op.get("name"), "kind": op.get("kind"), "document": doc,
                      "required": op.get("required") or []}
            if kind_ == "mutation":
                row(rows, kind="graphql", asset=asset, what="GraphQL mutation %s" % name,
                    exposes="a write path, recorded so the surface is complete",
                    why="a mutation writes; the sweep measures reads, so this row is recorded and not sent",
                    state="NOT MEASURED", score=0, citation=citation, graphql_operation=opmeta)
                continue
            if not doc:
                row(rows, kind="graphql", asset=asset, what="GraphQL operation %s with no document" % name,
                    exposes="unknown: a request with no query measures nothing",
                    why="the inventory row carries no document, so a request built from it would be a bodyless POST "
                        "that answers and measures nothing; needs the operation's own document",
                    state="NOT MEASURED", score=0, citation=citation, graphql_operation=opmeta)
                continue
            cls, deriv = derive_graphql_class(doc)
            if not cls:
                row(rows, kind="graphql", asset=asset,
                    what="GraphQL %s %s, class not derivable" % (kind_ or "query", name),
                    exposes="one operation on a shared endpoint, but no class can be derived from its document",
                    why="unplanned: the class could not be derived - %s. A class label with no derivation is a green "
                        "tick over a judgement nobody can check" % deriv,
                    state="NOT MEASURED", score=0, citation=citation, graphql_operation=opmeta)
                continue
            row(rows, kind="graphql", asset=asset, what="GraphQL %s %s" % (kind_ or "query", name),
                exposes="one operation on a shared endpoint, which a path-only row cannot express",
                why="the inventory named this operation and carries its document, so the request sends the query "
                    "instead of substituting the asset into a URL; the class is derived from the document and the "
                    "derivation is on the row",
                score=45, citation=citation, graphql_operation=opmeta,
                **{"class": cls, "class_derivation": deriv})
        if gops:
            notes.append("GraphQL: %d operation row(s) from %s, one per operation rather than one for the endpoint"
                         % (len(gops), rel(root, inv)))

    # 9. instruments that failed - recorded as NOT MEASURED, never as zero
    for rel_dir, summary in (("dorking", "summary.json"), ("github_exposure", "summary.json")):
        sp = p(rel_dir, summary)
        if not os.path.isfile(sp):
            continue
        doc = json.load(open(sp, encoding="utf-8"))
        status = str(doc.get("provider_status") or "").upper()
        kept = doc.get("candidates", doc.get("candidates_kept", 0))
        if status == "ERROR":
            row(rows, kind="info_disclosure", asset="%s (whole instrument)" % rel_dir,
                what="%s ran %s queries and the provider returned ERROR" % (rel_dir, doc.get("queries_run")),
                exposes="nothing measured: this is a hole in the recon, not a negative result",
                why="NOT MEASURED - a queue that showed this as %s candidates would be lying by omission" % kept,
                score=0, state="NOT MEASURED", citation="%s#provider_status" % rel(root, sp))
            notes.append("%s: provider ERROR, %s candidates kept -> recorded NOT MEASURED" % (rel_dir, kept))

    # 10. info disclosure summaries
    idir = p("info_disclosure")
    if os.path.isdir(idir):
        for f in sorted(os.listdir(idir)):
            if not f.endswith("_summary.json"):
                continue
            try:
                doc = json.load(open(os.path.join(idir, f), encoding="utf-8"))
            except ValueError:
                continue
            cand = doc.get("candidates", doc.get("content_leads", doc.get("leads", 0)))
            if cand:
                row(rows, kind="info_disclosure", asset=f.replace("_summary.json", ""),
                    what="%s candidate(s) of %s probed" % (cand, doc.get("probed", "?")),
                    exposes=doc.get("note") or "content the recon flagged",
                    why="the recon flagged content here and it has not been read",
                    score=55, citation="%s#candidates" % rel(root, os.path.join(idir, f)))

    # 11. live hosts, as the floor of the queue rather than the head
    lh = p("live", "hostname_targets.txt")
    if os.path.isfile(lh):
        hosts = [l.strip() for l in lines_of(lh) if l.strip().startswith("http")]
        for h in hosts:
            row(rows, kind="live_host", asset=h, what="a host the recon found live",
                exposes="surface, nothing specific yet",
                why="no signal attached: it is here so the queue is complete, not because it is first",
                score=10, citation="%s:%d" % (rel(root, lh), lines_of(lh).index(h) + 1))
        notes.append("live hosts: %d carried at the floor of the queue" % len(hosts))

    # Collapse variants of one endpoint into one row. The recon's preview lists the same path with a trailing dot, a
    # %3f, a query string - seven rows for one endpoint is how a queue of 495 stops being readable, and a person who
    # has to read seven identical lines will read none of them.
    def key(r):
        a = re.sub(r"%3f", "?", r["asset"], flags=re.I)
        a = re.sub(r"^https?://", "", a).split("?")[0].rstrip("/.")
        # A GraphQL operation is a distinct subject on a shared path, so the operation name is part of the key
        # (2026-12-16). Without it every operation on /graphql collapsed into one row and the queue kept one of them -
        # the same "one path, many operations" defect the source was added to fix, one step later.
        gop = r.get("graphql_operation") if isinstance(r.get("graphql_operation"), dict) else None
        return (a, r["class"], r["state"], (gop or {}).get("name"))

    merged, order = {}, []
    for r in rows:
        k = key(r)
        if k not in merged:
            merged[k] = dict(r, variants=[r["citation"]])
            order.append(k)
        else:
            m = merged[k]
            m["score"] = max(m["score"], r["score"])
            if len(m["variants"]) < 4:
                m["variants"].append(r["citation"])
    rows = []
    for k in order:
        m = merged[k]
        if len(m["variants"]) > 1:
            m["citation"] = "%s (+%d variant%s: %s)" % (
                m["variants"][0], len(m["variants"]) - 1, "" if len(m["variants"]) == 2 else "s",
                ", ".join(m["variants"][1:]))
            m["why"] = m["why"] + "; %d variant(s) of the same endpoint were folded into this row" % (len(m["variants"]) - 1)
        m.pop("variants", None)
        rows.append(m)

    # The recon already refuses rows: EXPOSURE_DESK.jsonl carries a disposition per URL and DISCLOSURE_DESK.md marks
    # some "OUT OF SCOPE: not in the programme allowlist". A queue that ranked one of those first sent a request the
    # recon had already refused - measured 2026-12-16 on cloudinary, where rank 1 was a third-party GitHub repository
    # the disclosure desk had marked out of scope. So the desk's own refusals are read and carried, not overridden.
    refused = {}
    desk = p("triage", "EXPOSURE_DESK.jsonl")
    if os.path.isfile(desk):
        for n, line in enumerate(lines_of(desk), 1):
            if not line.strip():
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if str(d.get("disposition") or "").upper() in ("OUT_OF_SCOPE", "OUT OF SCOPE", "REFUSED"):
                refused[str(d.get("url") or "")] = "disposition %s in %s:%d" % (d.get("disposition"),
                                                                                 rel(root, desk), n)
    md_desk = p("triage", "DISCLOSURE_DESK.md")
    if os.path.isfile(md_desk):
        for n, line in enumerate(lines_of(md_desk), 1):
            if "OUT OF SCOPE" in line.upper():
                m = re.search(r"https?://[^\s`]+", line)
                if m:
                    tail = line.split("OUT OF SCOPE", 1)[-1].lstrip(": ").strip()[:70]
                    refused.setdefault(m.group(0), "OUT OF SCOPE in %s:%d (%s)" % (rel(root, md_desk), n, tail))
    def refused_reason(asset):
        """The desk's refusal for a row, whether the row carries a URL or a `repo :: path` reference."""
        if asset in refused:
            return refused[asset]
        if " :: " in asset:
            repo, path = [x.strip() for x in asset.split(" :: ", 1)]
            for url, why in refused.items():
                if repo in url and path in url:
                    return why
        return None

    # A [BACKUP] tag on a delivery URL is decoration, not evidence: measured 2026-12-16, the row-1 asset of cloudinary's
    # queue served a public Google font to an unauthenticated GET, which is the CDN doing its job. So a tagged delivery
    # row is carried as observed-only and ranked last, and the tag stops scoring as a disclosure candidate.
    for r in rows:
        if "BACKUP" in (r.get("tags") or []) and re.search(r"(^|\.)(cloudinary\.com|amazonaws\.com|cloudfront\.net|"
                                                           r"blob\.core\.windows\.net|storage\.googleapis\.com)$",
                                                           re.sub(r"^https?://", "", str(r.get("asset") or "")).split("/")[0]):
            r["state"] = "observed only"
            r["score"] = 5
            r["why"] = ("a [BACKUP]-tagged URL on a delivery host: measured 2026-12-16, this shape served a public font "
                        "to an unauthenticated GET. The tag is decoration, not evidence")

    for r in rows:
        why = refused_reason(r["asset"])
        if why:
            r["state"] = "OUT OF SCOPE"
            r["score"] = 0
            r["why"] = "the recon's own disclosure desk refused this row: %s" % why
    if refused:
        notes.append("disclosure desk: %d row(s) it refused are carried as OUT OF SCOPE and rank last"
                     % sum(1 for r in rows if r["state"] == "OUT OF SCOPE"))

    rows.sort(key=lambda r: (-r["score"], r["asset"]))
    for i, r in enumerate(rows, 1):
        r["rank"] = i
    return rows, notes


def md(rows, notes, target, recon):
    out = ["# Hunt queue - %s" % target, "",
           "Built by `scripts/analyse_recon.py` from `%s`. %d row(s). Every row cites the recon file and line it came "
           "from; a row with no citation is not in this file." % (recon, len(rows)), ""]
    states = {}
    for r in rows:
        states[r["state"]] = states.get(r["state"], 0) + 1
    out.append("States: " + ", ".join("%s %d" % (k, v) for k, v in sorted(states.items())) + ".")
    if notes:
        out += ["", "## What the recon measured, in its own words"] + ["- " + n for n in notes]
    out += ["", "## The queue", "", "| # | state | asset | what it is | why | class | instrument | citation |",
            "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append("| %d | %s | `%s` | %s | %s | %s | %s | `%s` |" % (
            r["rank"], r["state"], r["asset"][:70].replace("|", "/"), r["what"][:80].replace("|", "/"),
            r["why"][:110].replace("|", "/"), r["class"], r["instrument"], r["citation"]))
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Turn a recon directory into one ordered hunt queue.")
    ap.add_argument("--recon", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--scope", help="programmes/<slug>/scope.json; rows whose host it does not name are marked OUT OF SCOPE")
    ap.add_argument("--out", required=True, help="output prefix; writes <out>.jsonl and <out>.md")
    a = ap.parse_args(argv)
    if not os.path.isdir(a.recon):
        print("analyse_recon: %s is not a directory" % a.recon, file=sys.stderr)
        return 1
    rows, notes = analyse(a.recon, a.target)
    if a.scope:
        # Exact scope membership, never a suffix test: `admin.cloudinary.com` ends with a named host and is not named.
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from scope_match import in_scope
        scope_doc = json.load(open(a.scope, encoding="utf-8"))
        dropped = 0
        for r in rows:
            asset = str(r.get("asset") or "")
            if not asset.startswith("http"):
                continue
            ok, why = in_scope(scope_doc, asset)
            if not ok:
                r["state"] = "OUT OF SCOPE"
                r["score"] = 0
                r["why"] = "the programme scope does not name this host: %s" % why
                dropped += 1
        if dropped:
            notes.append("scope: %d row(s) point at hosts the programme does not name, carried OUT OF SCOPE" % dropped)
    if not rows:
        print("analyse_recon: the recon directory produced no rows at all, which is a failure of this stage rather "
              "than a target with nothing in it", file=sys.stderr)
        return 1
    with open(a.out + ".jsonl", "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True) + "\n")
    open(a.out + ".md", "w", encoding="utf-8").write(md(rows, notes, a.target, a.recon))
    actionable = sum(1 for r in rows if r["state"] == "actionable")
    oos = sum(1 for r in rows if r["state"] == "OUT OF SCOPE")
    print("%d row(s): %d actionable, %d NOT MEASURED, %d OUT OF SCOPE, %d observed" % (
        len(rows), actionable, sum(1 for r in rows if r["state"] == "NOT MEASURED"), oos,
        sum(1 for r in rows if r["state"] == "observed only")))
    print("wrote %s.jsonl and %s.md" % (a.out, a.out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
