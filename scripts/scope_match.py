#!/usr/bin/env python3
"""scope_match - is this host named by the programme, exactly, or does a published wildcard cover it?

The error this exists to prevent, made 2026-12-16: `admin.cloudinary.com` was checked with `host.endswith(".cloudinary.com")`
and came back in scope, because `cloudinary.com` is a named asset. Cloudinary names five literal assets and publishes no
wildcard, so `admin.cloudinary.com` is not in scope and no request may go there. A matcher that is convenient rather
than exact is the same error as ranking a decorated string - the answer looks right and the work is wrong.

The rule, in one line: **match the scope's asset strings exactly, and where a programme publishes a wildcard, match that.
Never a suffix test on a named host.**

    from scope_match import in_scope
    in_scope(scope_doc, "admin.cloudinary.com")   -> (False, "not named: the programme names cloudinary.com, which
                                                             does not cover its subdomains")

The scope document is the shape `programmes/<slug>/scope.json` uses: `in_scope_hosts` (literal hosts, wildcards allowed
as `*.example.com`), and optionally `assets[]` whose `covers` values may carry a path (`https://cloudinary.com/console`),
in which case the path is part of what is named.
"""
import re
import sys
from urllib.parse import urlparse


def _norm(h):
    return (h or "").strip().lower().rstrip(".")


def _assets(doc):
    """[(host, path_or_None)] from in_scope_hosts and assets[].covers."""
    out = []
    for h in doc.get("in_scope_hosts") or []:
        out.append((_norm(h), None))
    for a in doc.get("assets") or []:
        cov = str(a.get("covers") or "")
        if not cov:
            continue
        if "://" in cov:
            u = urlparse(cov)
            out.append((_norm(u.netloc), (u.path or "").rstrip("/") or None))
        else:
            out.append((_norm(cov.split("/")[0]), None))
    return out


def in_scope(doc, target):
    """(bool, reason). `target` is a host or a URL. Wildcards match subdomains only, never the apex."""
    if "://" in str(target):
        u = urlparse(target)
        host, path = _norm(u.netloc), (u.path or "")
    else:
        host, path = _norm(target.split("/")[0]), ""
    named = _assets(doc)
    if not named:
        return False, "the scope document names no assets, and an empty list is not permission"
    # The exclusion list is checked first, and this was the defect until 2026-12-17: `out_of_scope_hosts` was
    # written by every record that has one and read by nothing here, so a wildcard authorised hosts the programme
    # had explicitly refused - doctolib's `*.doctolib.fr` covered `dmp.doctolib.fr`, which its own page excludes.
    # A refusal that the matcher cannot see is not a refusal, and an allow-list with an inert deny-list is the
    # shape that lets a run touch a forbidden host while every gate reads green.
    for x in doc.get("out_of_scope_hosts") or []:
        ex = _norm(x.get("host") if isinstance(x, dict) else x)
        if not ex:
            continue
        if ex.startswith("*.") and host.endswith("." + ex[2:]):
            return False, "excluded by the programme: %s is named out of scope" % ex
        if host == ex:
            return False, "excluded by the programme: %s is named out of scope" % ex
    for h, p in named:
        if h.startswith("*."):
            base = h[2:]
            if host.endswith("." + base):
                return True, "covered by the published wildcard %s" % h
            continue
        if host == h:
            if p and not (path == p or path.startswith(p + "/")):
                return False, ("the asset is named with a path (%s%s) and this request is for %s" % (h, p, path or "/"))
            return True, "named asset %s%s" % (h, p or "")
    return False, ("not named: the programme names %s, and a name does not cover its subdomains"
                   % ", ".join(sorted({h for h, _ in named})))


def main(argv=None):
    import argparse, json
    ap = argparse.ArgumentParser(description="Exact scope membership, never a suffix test.")
    ap.add_argument("--scope", required=True, help="programmes/<slug>/scope.json")
    ap.add_argument("targets", nargs="+")
    a = ap.parse_args(argv)
    doc = json.load(open(a.scope, encoding="utf-8"))
    rc = 0
    for t in a.targets:
        ok, why = in_scope(doc, t)
        print("%-8s %-42s %s" % ("IN" if ok else "OUT", t, why))
        rc |= 0 if ok else 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
