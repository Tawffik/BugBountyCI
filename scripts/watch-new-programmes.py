#!/usr/bin/env python3
"""Watch the platforms' public programme listings for new programmes, with no agent in the loop.

The question this answers is "what happens when the agent is not there". The answer has to be a scheduled workflow in
this repository that reads the listings itself, diffs them against a baseline committed here, and writes its finding
here. Nothing in this path depends on an agent's filesystem or on anybody's memory.

Three rules the code holds itself to, because each one is a way a watcher gets ignored:

1. A source that cannot be read is recorded as NOT READABLE, with the status it returned. It is never reported as
   "nothing new". A watcher that says "quiet" because it was logged out is worse than no watcher.
2. Silence when nothing is new: exit 0, no file written, no commit. A daily "no change" commit is how a watcher trains
   its reader to stop looking.
3. The baseline is a committed file. The next run reads it from git, not from anything an agent kept.

Exit codes, because a caller has to be able to tell these apart without parsing prose:
  0  nothing new, and every source was read
 10  at least one new programme found (baseline and report written, caller commits them)
  2  nothing new, but at least one source could not be read
 12  new programmes found and at least one source could not be read
"""

import json
import os
import sys
import urllib.error
import urllib.request
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE = os.path.join(ROOT, "_state", "programme-baseline.json")
REPORT = os.path.join(ROOT, "_state", "programme-watch-report.md")
UA = "bounty-targets-watcher/1 (+https://github.com/Tawffik/bounty-targets)"
TIMEOUT = 30

# The access gate this estate answers before any work is spent on a programme: it has to be joinable with an email
# address, and must not want a card, a signed contract or identity documents. A public listing can answer "open
# submissions, pays a bounty"; it cannot answer the card/contract/KYC half, which lives in the programme's policy or
# in its scope CSV, and those are behind a membership. So the gate answer is PASS only when the listing answers the
# half it can and the scope was read; otherwise UNKNOWN with the reason. Guessing here would put a card-requiring
# programme into the recon queue, and that is the one mistake this gate exists to prevent.
SOURCES = [
    {"name": "hackerone", "kind": "hackerone", "url": "https://hackerone.com/programs/search?query=type%3Ahackerone&sort=published_at%3Adescending&page=1"},
    {"name": "bugcrowd", "kind": "bugcrowd", "url": "https://bugcrowd.com/engagements.json?category=bug_bounty&page=1&sort_by=promoted&sort_direction=desc"},
    {"name": "yeswehack", "kind": "yeswehack", "url": "https://api.yeswehack.com/programs?page=1"},
    {"name": "intigriti", "kind": "unsupported", "url": "https://api.intigriti.com/external/programs/public?statusId=2",
     "why": "the public listing endpoint this estate knows returns 404; the programme list is behind a login"},
    {"name": "immunefi", "kind": "unsupported", "url": "https://immunefi.com/public-api/projects/",
     "why": "no public listing endpoint returns a machine-readable programme list without a login"},
    {"name": "openbugbounty", "kind": "unsupported", "url": "https://www.openbugbounty.org/bugbounty-list/",
     "why": "the listing page answers 403 to a datacentre client without a browser"},
]


def fetch(url):
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
        return r.status, r.read().decode("utf-8", "replace")


def read_hackerone(payload):
    out = []
    for p in json.loads(payload).get("results", []):
        handle = (p.get("url") or "").strip("/")
        if not handle:
            continue
        meta = p.get("meta") or {}
        out.append({"handle": handle, "name": p.get("name") or handle,
                    "open": (meta.get("submission_state") == "open"),
                    "bounty": bool(meta.get("minimum_bounty"))})
    return out


def read_bugcrowd(payload):
    out = []
    for p in json.loads(payload).get("engagements", []):
        handle = (p.get("briefUrl") or "").replace("/engagements/", "").strip("/")
        if not handle:
            continue
        rew = p.get("rewardSummary") or {}
        out.append({"handle": handle, "name": p.get("name") or handle,
                    "open": not p.get("isBanned", False), "bounty": bool(rew.get("minReward"))})
    return out


def read_yeswehack(payload):
    out = []
    for p in json.loads(payload).get("items", []):
        handle = p.get("slug")
        if not handle:
            continue
        out.append({"handle": handle, "name": p.get("title") or handle,
                    "open": p.get("status") in ("V", "public"), "bounty": bool(p.get("bounty"))})
    return out


READERS = {"hackerone": read_hackerone, "bugcrowd": read_bugcrowd, "yeswehack": read_yeswehack}


def read_source(src):
    """Return (programmes, None) or (None, reason). The reason is prose a human reads, never an empty list."""
    if src["kind"] == "unsupported":
        return None, "NOT READABLE: %s" % src.get("why", "no reader for this platform")
    try:
        status, body = fetch(src["url"])
    except urllib.error.HTTPError as e:
        return None, "NOT READABLE: HTTP %s at %s" % (e.code, src["url"])
    except Exception as e:  # a watcher that dies on a socket error reads as "quiet", so this is caught and named
        return None, "NOT READABLE: %s: %s" % (type(e).__name__, e)
    try:
        return READERS[src["kind"]](body), None
    except Exception as e:
        return None, "NOT READABLE: listing parsed as %s: %s" % (type(e).__name__, e)


def load_baseline():
    if not os.path.isfile(BASELINE):
        return None
    with open(BASELINE, encoding="utf-8") as f:
        return json.load(f)


def gate_answer(p):
    if not p["open"]:
        return "FAIL", "submissions are not open on the public listing"
    if not p["bounty"]:
        return "FAIL", "the public listing shows no bounty"
    return "UNKNOWN", "the listing shows open submissions and a bounty, but the card/contract/KYC half is in the " \
                      "programme policy, which needs a membership to read"


def dispatch_recon(domain):
    """Dispatch this repository's own recon workflow for one programme, when a target domain is known.

    The recon workflow in this repository takes a `target` domain, not a programme handle, and a public listing does not
    carry one: the domains live in the programme's scope, which needs a membership to read. So this is called only with
    a domain in hand, and today the gate cannot supply one - the line says so rather than dispatching a guess at what
    the target is. Same-repo dispatch, so it uses this run's own GITHUB_TOKEN and needs no second credential.
    """
    if not domain:
        return "recon not dispatched (the public listing carries no target domain; the domains are in the scope, " \
               "which needs a membership to read)"
    token = os.environ.get("RECON_DISPATCH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    repo = os.environ.get("RECON_REPO") or os.environ.get("GITHUB_REPOSITORY")
    workflow = os.environ.get("RECON_WORKFLOW", "zero-track-hunter.yml")
    if not (token and repo):
        return "recon not dispatched (no token or repository in this run)"
    url = "https://api.github.com/repos/%s/actions/workflows/%s/dispatches" % (repo, workflow)
    body = json.dumps({"ref": os.environ.get("RECON_REF", "main"),
                       "inputs": {"target": domain, "hunting_mode": "light"}}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Authorization": "token " + token, "Accept": "application/vnd.github+json",
                                          "Content-Type": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return "recon dispatched for %s (HTTP %s)" % (domain, r.status)
    except Exception as e:
        return "recon dispatch FAILED: %s: %s" % (type(e).__name__, e)


def main():
    baseline = load_baseline()
    seeding = baseline is None
    baseline = baseline or {}
    today = date.today().isoformat()
    new, unreadable, changed = [], [], False

    for src in SOURCES:
        programmes, reason = read_source(src)
        if reason:
            unreadable.append((src["name"], reason))
            print("%-22s %s" % (src["name"], reason))
            continue
        print("%-22s %d programme(s) read" % (src["name"], len(programmes)))
        known = baseline.get(src["name"], {})
        for p in programmes:
            if p["handle"] in known:
                continue
            if seeding:
                known[p["handle"]] = {"name": p["name"], "first_seen": today}
                continue
            gate, why = gate_answer(p)
            line = "NEW PROGRAMME: %s/%s (%s) - access gate %s" % (src["name"], p["handle"], p["name"], gate)
            if gate == "PASS":
                line += " - " + dispatch_recon(p.get("domain"))
            else:
                line += " - recon not dispatched (%s)" % why
            print(line)
            new.append(line)
            known[p["handle"]] = {"name": p["name"], "first_seen": today, "gate": gate}
        if seeding:
            changed = True
        baseline[src["name"]] = known

    if seeding:
        os.makedirs(os.path.dirname(BASELINE), exist_ok=True)
        with open(BASELINE, "w", encoding="utf-8") as f:
            json.dump(baseline, f, indent=1, sort_keys=True)
            f.write("\n")
        total = sum(len(v) for v in baseline.values())
        print("SEEDED: %d programme(s) recorded as the baseline; no dispatch on the seeding run" % total)
        return 2 if unreadable else 0

    if new:
        with open(BASELINE, "w", encoding="utf-8") as f:
            json.dump(baseline, f, indent=1, sort_keys=True)
            f.write("\n")
        header = "" if os.path.isfile(REPORT) else ("# New programme watch\n\nOne line per programme this workflow "
                                                    "found that the baseline did not have. Silence means nothing "
                                                    "new; a source that could not be read is named in the run log "
                                                    "and in the line below it.\n\n")
        with open(REPORT, "a", encoding="utf-8") as f:
            f.write(header)
            for line in new:
                f.write("- %s %s\n" % (today, line))
            for name, reason in unreadable:
                f.write("- %s %s %s\n" % (today, name, reason))
    if new:
        print("FOUND %d new programme(s); baseline and report updated" % len(new))
    elif unreadable:
        print("NO CHANGE from every source that was read; %d source(s) NOT READABLE" % len(unreadable))
    else:
        print("NO CHANGE: every source that was readable matches the baseline")
    if new and unreadable:
        return 12
    return 10 if new else (2 if unreadable else 0)


if __name__ == "__main__":
    sys.exit(main())
