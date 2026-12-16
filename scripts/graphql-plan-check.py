#!/usr/bin/env python3
"""graphql-plan-check - a GraphQL row is planned by its document, or it is not planned at all.

Why this exists (2026-12-16). The inventory names a GraphQL subject as operations, one row per operation carrying the
document to send. The queue used to drop that field, so a `/graphql` row was planned by substituting its asset into the
class's `url_template`: `POST https://host/graphql` with no query. The fragment of a `/graphql#getPastes` asset never
leaves the client, so that request succeeds, answers, and measures nothing - once per operation. It is the quietest
failure shape in the estate: no error, no empty result, a row that looks planned.

**A row that exists is not a row that plans.** This check reads a queue and the plans built from it and refuses when a
GraphQL operation's request does not carry its own document, naming the operation whose document was dropped. A bodyless
POST is the failure it exists for, so it is the planted case that must still fire.

    python3 scripts/graphql-plan-check.py --queue /tmp/q.jsonl --plans /tmp/plans.json
    python3 scripts/graphql-plan-check.py --prove
"""
import argparse
import json
import os
import shutil
import sys
import tempfile


def class_without_derivation(queue):
    """Operations that carry a class and no derivation of it.

    A class label with no derivation is a green tick over a judgement nobody can check - the same shape as a receipt
    with no skill. The class is a heuristic derived from the document, so the only thing that keeps it correctable is
    that every use prints what it was derived from: the argument, the document, and the sentence that says why.
    """
    out = []
    for line in open(queue, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        op = row.get("graphql_operation")
        if not isinstance(op, dict) or str(op.get("kind") or "").lower() == "mutation":
            continue
        if row.get("state") != "actionable":
            continue
        d = row.get("class_derivation")
        if not isinstance(d, dict) or not d.get("argument") or not d.get("document") or not d.get("rule"):
            out.append((op.get("name") or "(unnamed)", row.get("class")))
    return out


def operations(queue):
    """The GraphQL operations a queue asks to be planned: (name, document) for each non-mutation operation."""
    out = []
    for line in open(queue, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        op = row.get("graphql_operation")
        if not isinstance(op, dict):
            continue
        if str(op.get("kind") or "").lower() == "mutation":
            continue
        # Only an actionable row asks for a plan. A row the queue left unplanned carries the reason it could not be
        # derived, and demanding a plan for it would push a lane to plan a row the queue already refused.
        if row.get("state") != "actionable":
            continue
        out.append((op.get("name") or "(unnamed)", str(op.get("document") or "")))
    return out


def plans_of(path):
    doc = json.load(open(path, encoding="utf-8"))
    return doc if isinstance(doc, list) else [doc]


def judge(queue, plans_path):
    """(refusals, checked). A refusal names the operation, because that is the row a reader has to go and fix."""
    refusals, checked = [], 0
    plans = plans_of(plans_path)
    by_op = {}
    for p in plans:
        op = p.get("graphql_operation") or {}
        by_op[op.get("name") or "(unnamed)"] = p
    for name, cls in class_without_derivation(queue):
        refusals.append("%s: carries class %r with no derivation - name the argument, the document and the reason it "
                        "is that class, or leave the row unplanned" % (name, cls))
    for name, document in operations(queue):
        checked += 1
        plan = by_op.get(name)
        if plan is None:
            refusals.append("%s: no plan was built for this operation" % name)
            continue
        body = plan.get("request", {}).get("body")
        if not body:
            refusals.append("%s: the plan's request has no body, so it is the bodyless POST that measures nothing"
                            % name)
            continue
        try:
            payload = json.loads(body)
        except ValueError:
            refusals.append("%s: the plan's body is not JSON, so no query travels with the request" % name)
            continue
        if not str(payload.get("query") or "").strip():
            refusals.append("%s: the plan's body carries no `query`, so the document was dropped" % name)
            continue
        if document and payload["query"].strip() != document.strip():
            refusals.append("%s: the plan's `query` is not the operation's document" % name)
    return refusals, checked


def prove():
    """The consumer is the thing under test: `hunt_plan.plan()` must carry the document, and a bodyless POST must fail."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import hunt_plan
    ok, total = 0, 0
    root = tempfile.mkdtemp(prefix="graphql-plan-")
    try:
        doc = "query getPastes { pastes { id } }"
        cls = {"id": "authz", "queue_class": "access control",
               "falsifier": "the endpoint answers the same for a second identity",
               "source": {"kind": "disclosed-report", "report": "r", "url": "u"},
               "request": {"method": "POST", "url_template": "{url}", "headers": {}, "body": ""}}
        mapdoc = {"status": "ok"}
        row = {"rank": 1, "asset": "https://api.example/graphql", "class": "endpoint inventory", "citation": "inv:1",
               "graphql_operation": {"name": "getPastes", "kind": "query", "document": doc, "required": []}}
        plan, refusal = hunt_plan.plan(row, cls, mapdoc)
        good = plan is not None and json.loads(plan["request"]["body"])["query"] == doc
        print("  %s  the consumer carries the document into the request body (refusal=%r)"
              % ("PASS" if good else "FAIL", refusal))
        ok, total = ok + bool(good), total + 1
        bad = {"schema": "bounty-targets.hunt-plan.v1",
               "graphql_operation": {"name": "getPastes", "kind": "query"},
               "request": {"method": "POST", "url": "https://api.example/graphql", "headers": {}, "body": None}}
        q = os.path.join(root, "q.jsonl")
        deriv = {"argument": "$id", "document": doc, "rule": "reads an object by id"}
        open(q, "w").write(json.dumps({"state": "actionable", "class": "access control",
                                       "class_derivation": deriv,
                                       "graphql_operation": {"name": "getPastes", "kind": "query",
                                                             "document": doc}}) + "\n")
        pp = os.path.join(root, "bad.json")
        json.dump([bad], open(pp, "w"))
        refusals, checked = judge(q, pp)
        good = checked == 1 and len(refusals) == 1 and "getPastes" in refusals[0] and "no body" in refusals[0]
        print("  %s  a bodyless POST is refused and names the operation: %s"
              % ("PASS" if good else "FAIL", refusals[0] if refusals else "(nothing refused)"))
        ok, total = ok + bool(good), total + 1
        json.dump([plan], open(pp, "w"))
        refusals, checked = judge(q, pp)
        good = checked == 1 and refusals == []
        print("  %s  a plan carrying the document passes" % ("PASS" if good else "FAIL"))
        ok, total = ok + bool(good), total + 1
        open(q, "w").write(json.dumps({"state": "actionable", "class": "access control",
                                       "graphql_operation": {"name": "getPastes", "kind": "query",
                                                             "document": doc}}) + "\n")
        json.dump([plan], open(pp, "w"))
        refusals, checked = judge(q, pp)
        good = len(refusals) == 1 and "no derivation" in refusals[0] and "getPastes" in refusals[0]
        print("  %s  a class with no derivation is refused: %s"
              % ("PASS" if good else "FAIL", refusals[0] if refusals else "(nothing refused)"))
        ok, total = ok + bool(good), total + 1
        open(q, "w").write(json.dumps({"graphql_operation": {"name": "createPaste", "kind": "mutation",
                                                             "document": "mutation { x }"}}) + "\n")
        refusals, checked = judge(q, pp)
        good = checked == 0 and refusals == []
        print("  %s  a mutation is not demanded as a plan" % ("PASS" if good else "FAIL"))
        ok, total = ok + bool(good), total + 1
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print("graphql-plan-check: %s (%d/%d)" % ("OK" if ok == total else "FAILED", ok, total))
    return 0 if ok == total else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="graphql-plan-check")
    ap.add_argument("--queue")
    ap.add_argument("--plans")
    ap.add_argument("--prove", action="store_true")
    a = ap.parse_args(argv)
    if a.prove:
        return prove()
    if not a.queue or not a.plans:
        ap.error("--queue and --plans are required unless --prove")
    refusals, checked = judge(a.queue, a.plans)
    print("graphql-plan-check: %d operation(s) checked, %d refused" % (checked, len(refusals)))
    for r in refusals:
        print("  REFUSED %s" % r)
    return 1 if refusals else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
