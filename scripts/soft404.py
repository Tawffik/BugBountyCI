#!/usr/bin/env python3
"""A 200 is not an exposure until the body differs from the body of a path that cannot exist.

Confirmed on OWASP Juice Shop: /package.json.bak and /.git/config both answered 200 with the
same 9,984-byte SPA fallback. A stage that counted status codes would have reported four
exposures where two are real, and a false exposure is worse than a zero - it is the first
thing a triager rejects, and it costs the target's credibility.

The check is a canary: fetch paths that cannot exist, record what the server does for them,
and treat any other path whose response matches that signature as not found whatever its code.

  python3 scripts/soft404.py --base http://127.0.0.1:3001 --urls urls.txt --out soft404.json

Exit 0 when every URL could be classified, 1 when a URL could not be reached, so a caller
cannot mistake "unreachable" for "not an exposure".
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import string
import sys
import urllib.error
import urllib.request

UA = "bugbountyci-soft404/1"
NEAR_BYTES = 32          # same status, same type, within this many bytes of the canary


def fetch(url, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
            return {"status": r.status, "length": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "ctype": (r.headers.get("Content-Type") or "").split(";")[0].strip()}
    except urllib.error.HTTPError as e:
        body = e.read()
        return {"status": e.code, "length": len(body),
                "sha256": hashlib.sha256(body).hexdigest(),
                "ctype": (e.headers.get("Content-Type") or "").split(";")[0].strip()}
    except Exception as exc:                      # noqa: BLE001 - any transport failure is unreachable
        return {"status": None, "error": str(exc)}


def canaries(base, count=3, timeout=8):
    """What the server does for paths that cannot exist. One canary is a guess; three are a signature."""
    seen = []
    for _ in range(count):
        name = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(24))
        r = fetch(base.rstrip("/") + "/" + name + ".txt", timeout)
        if r.get("status") is not None:
            seen.append(r)
    return seen


def classify(url, sigs, timeout=8):
    r = fetch(url, timeout)
    if r.get("status") is None:
        return "unreachable", r
    for s in sigs:
        if r["status"] == s["status"] and r["sha256"] == s["sha256"]:
            return "soft-404", r
        if (r["status"] == s["status"] and r["ctype"] == s["ctype"]
                and abs(r["length"] - s["length"]) <= NEAR_BYTES):
            return "soft-404", r
    return "differs", r


def main(argv=None):
    ap = argparse.ArgumentParser(description="Tell a real response from the server's not-found page.")
    ap.add_argument("--base", required=True, help="scheme://host[:port] of the target")
    ap.add_argument("--urls", required=True, help="file with one URL or path per line")
    ap.add_argument("--out", default="", help="write the JSON here")
    ap.add_argument("--timeout", type=int, default=8)
    args = ap.parse_args(argv)

    sigs = canaries(args.base, timeout=args.timeout)
    if not sigs:
        print("soft404: no canary answered; cannot classify anything on this target", file=sys.stderr)
        return 1

    rows, unreachable = [], 0
    for line in open(args.urls, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        url = line if line.startswith("http") else args.base.rstrip("/") + "/" + line.lstrip("/")
        verdict, r = classify(url, sigs, args.timeout)
        if verdict == "unreachable":
            unreachable += 1
        rows.append({"url": url, "verdict": verdict, **{k: r.get(k) for k in ("status", "length", "ctype", "error")}})

    real = [x for x in rows if x["verdict"] == "differs"]
    soft = [x for x in rows if x["verdict"] == "soft-404"]
    out = {"canaries": sigs, "checked": len(rows), "differs": len(real), "soft_404": len(soft),
           "unreachable": unreachable, "rows": rows}
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)
    print("soft404: %d checked, %d differ from the not-found page, %d are the not-found page, %d unreachable"
          % (len(rows), len(real), len(soft), unreachable))
    for x in rows:
        print("  %-12s %s" % (x["verdict"], x["url"]))
    return 1 if unreachable else 0


if __name__ == "__main__":
    sys.exit(main())
