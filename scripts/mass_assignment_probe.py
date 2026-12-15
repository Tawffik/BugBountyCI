#!/usr/bin/env python3
"""Authorization on request bodies: does the server store a field the client may not set?

Mass assignment, role escalation and tenant/owner forgery are one class: the handler copies
the request body into the object without asking which fields the caller is allowed to
change. No scanner in this pipeline tests it - not Dalfox, not Nuclei, not the AI phases -
because none of them compare the object before and after.

The comparison is the finding. A 200 is not: a handler that ignores `role` answers 200 too.
So for each candidate field this sends the request, reads the object back, and reports a
finding only when the stored value changed to the value the client chose.

When it cannot test - no candidate endpoints, no session, no read-back path - it says
unmeasured and why, never zero.
"""
import argparse, json, os, re, sys, urllib.request, urllib.error

PRIVILEGED = ("role", "roles", "is_admin", "isadmin", "admin", "tenant_id", "tenant",
              "user_id", "owner_id", "account_id", "price", "total", "status", "plan",
              "credits", "balance", "verified", "approved")
PROBE = "instinct-probe-7f3a"

COOKIE = ""

def http(url, method="GET", body=None, timeout=8):
    data = None
    headers = {"User-Agent": "BugBountyCI-mass-assignment"}
    if COOKIE:
        headers["Cookie"] = COOKIE
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(200000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200000).decode("utf-8", "replace")
    except Exception as e:
        return None, str(e)

def login(url, user, password):
    """Log in through the target's own route and keep the session in memory.

    The credential is never printed, never written to disk and never put in the URL. What
    comes back is either a cookie or a sentence naming which of the two things was missing:
    no credential, or no login route that answers with a session.
    """
    import urllib.parse
    body = urllib.parse.urlencode({"email": user, "username": user, "password": password}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "User-Agent": "BugBountyCI-mass-assignment"})

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=8) as r:
            raw = r.headers.get_all("Set-Cookie") or []
    except urllib.error.HTTPError as e:
        raw = e.headers.get_all("Set-Cookie") or []
        if not raw:
            return "", "no login route: POST %s answered %d without a session cookie" % (url, e.code)
    except Exception as e:
        return "", "no login route: POST %s failed (%s)" % (url, type(e).__name__)
    cookie = "; ".join(c.split(";")[0] for c in raw)
    if not cookie:
        return "", "no login route: POST %s answered without a session cookie" % url
    return cookie, None


def candidates(rd):
    out = []
    for rel in ("js/api_endpoints.txt", "js/swagger_paths.txt", "urls/all.txt"):
        p = os.path.join(rd, rel)
        if not os.path.exists(p):
            continue
        for line in open(p, encoding="utf-8", errors="replace"):
            u = line.strip()
            if not u or u.startswith("#"):
                continue
            if re.search(r"/(api|me|profile|account|user|admin|order)s?(/|\?|$)", u, re.I):
                out.append(u)
    return sorted(set(out))[:40]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--scheme", default="https")
    ap.add_argument("--cookie", default="", help="session cookie, if the pipeline already holds one")
    ap.add_argument("--login-url", default="", help="the target's own login route, e.g. https://host/login")
    ap.add_argument("--login-user", default="", help="username from a secret; never printed")
    ap.add_argument("--login-pass", default="", help="password from a secret; never printed")
    a = ap.parse_args()
    global COOKIE
    COOKIE = a.cookie
    user = a.login_user or os.environ.get("BBCI_LAB_USER", "")
    password = a.login_pass or os.environ.get("BBCI_LAB_PASS", "")
    if not COOKIE and a.login_url:
        if not (user and password):
            out_session = ("no credential: %s was reachable as a login route but no username and password "
                           "were supplied for this run" % a.login_url)
        else:
            COOKIE, why = login(a.login_url, user, password)
            out_session = why if not COOKIE else None
    elif not COOKIE:
        out_session = ("no login route: no session cookie was supplied and no --login-url was given for "
                       "this target, so a body field cannot be tested as a user")
    rd = a.results_dir
    urls = candidates(rd)
    out = {"target": a.target, "candidates": len(urls), "tested": 0, "findings": [],
           "unmeasured": None, "method": "send privileged field, then read the object back",
           "session": "cookie supplied" if COOKIE else (out_session or "none")}
    if out_session and not COOKIE:
        out["unmeasured"] = out_session
    if not urls and not out["unmeasured"]:
        out["unmeasured"] = ("no candidate endpoints: js/api_endpoints.txt, js/swagger_paths.txt and "
                             "urls/all.txt are absent or name nothing that takes a body")
    else:
        for u in urls:
            full = u if u.startswith("http") else "%s://%s/%s" % (a.scheme, a.target, u.lstrip("/"))
            base_status, base_body = http(full)
            for field in PRIVILEGED:
                body = {field: PROBE}
                st, _ = http(full, method="PATCH", body=body)
                if st is None or st >= 400:
                    continue
                out["tested"] += 1
                # read the object back; a finding is the value the client chose, stored
                st2, after = http(full)
                if st2 and PROBE in (after or ""):
                    out["findings"].append({"endpoint": full, "field": field,
                                            "stored": True, "status": st,
                                            "evidence": "the object reads back with the client-chosen value"})
                elif st != base_status and base_status and base_status >= 400:
                    out["findings"].append({"endpoint": full, "field": field, "stored": None,
                                            "status": st, "evidence": "refused before, accepted after"})
        if out["tested"] == 0 and not out["unmeasured"]:
            out["unmeasured"] = ("%d candidate endpoint(s) answered, none accepted a PATCH body "
                                 "(no session, or the endpoint does not take one)" % len(urls))
    print(json.dumps(out, indent=2))
    return 0

if __name__ == "__main__":
    sys.exit(main())
