#!/usr/bin/env python3
"""DONE or NOT DONE for this project, by running a check rather than describing it.

    python3 done_check.py          # exit 0 when DONE, 1 when NOT DONE

A check that cannot run is NOT DONE, never a pass. The last line names the one
thing left, so a lane that runs this reports a number instead of an opinion.
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))


def exists(path):
    ok = os.path.exists(os.path.join(ROOT, path))
    return ok, path, "present" if ok else "missing"


def nonempty(path):
    ok, p, why = exists(path)
    if not ok:
        return ok, path, why
    size = os.path.getsize(os.path.join(ROOT, path))
    return size > 0, path, str(size) + " bytes"


def json_has(path, key):
    ok, p, why = exists(path)
    if not ok:
        return ok, path, why
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        return False, path, "does not parse: " + str(exc)
    return (key in data), path, ("has " + key) if key in data else ("no " + key)


CHECKS = [
    ("pipeline directory", lambda: exists("pipeline")),
    ("CI workflows", lambda: exists(".github/workflows")),
    ("scope.txt", lambda: nonempty("scope.txt")),
    ("engineering ledger", lambda: nonempty("ENGINEERING_LEDGER.md"))
]


def main():
    results, first = [], ""
    for label, fn in CHECKS:
        ok, what, evidence = fn()
        results.append({"check": label, "artifact": what, "ok": ok, "evidence": evidence})
        if not ok and not first:
            first = label
    done = all(r["ok"] for r in results)
    for r in results:
        print("%-5s %-34s %s (%s)" % ("ok" if r["ok"] else "FAIL", r["check"], r["artifact"], r["evidence"]))
    print("")
    print("DONE" if done else "NOT DONE")
    if not done:
        print("one thing left: " + first)
    return 0 if done else 1


if __name__ == "__main__":
    sys.exit(main())
