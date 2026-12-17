#!/usr/bin/env python3
"""scope_guard_selftest - proves the guard refuses and that it returns recorded terms.

Run from the repo root:  python3 scripts/scope_guard_selftest.py
Exit 0 all cases behave, 1 a case behaved wrongly.

The cases are the ones that decide whether the guard is a guard:
  1 a live programme with no recorded terms is refused            (the state of 52 of 54 today)
  2 a host outside the authority is refused
  3 a programme with recorded terms returns exactly those headers
  4 a recorded User-Agent that is a description is refused
  5 a programme with a rate but no headers is refused
  6 the CLI exits 2, not 0, when it cannot read the authority
  8 a programme whose words forbid automation is refused on automation, not on the empty rate field
  9 a programme that publishes no number, with the quote and the date, is paced at the estate default
 10 the same claim without the quote and the date is refused
 11 a programme recorded unread is refused by name
 12 a programme with a quote but no basis is unread: words without a basis are not a basis
 13 a policy that says nothing, with the terms searched and the date, is paced at the estate default
 15 a header whose value is not held refuses the run by name, even where a rate is published
 14 the same with no terms searched is refused: a silent record has to say where it looked
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import scope_guard as g  # noqa: E402

FIXTURE = """
default_max_risk_tier: active_safe
programs:
- id: fixture-recorded
  approved: true
  live: true
  rate_limit_rps: 2
  required_headers:
  - 'User-Agent: BugBountyCI-fixture/1.0'
  - 'X-Fixture: one'
  in_scope:
  - pattern: recorded.example
- id: fixture-prose
  approved: true
  live: true
  rate_limit_rps: 1
  required_headers:
  - 'User-Agent: the one the programme page publishes'
  in_scope:
  - pattern: prose.example
- id: fixture-rate-only
  approved: true
  live: true
  rate_limit_rps: 1
  required_headers: []
  in_scope:
  - pattern: rateonly.example
- id: fixture-unrecorded
  approved: true
  live: true
  in_scope:
  - pattern: unrecorded.example
- id: fixture-manual-only
  approved: true
  live: true
  automation: manual_only
  rate_limit_basis: none_published
  rate_limit_quote: Automated tools or scripts designed to overload our infrastructure are not permitted for use in testing.
  rate_limit_as_of: '2026-12-17'
  required_headers:
  - 'User-Agent: BugBountyCI-fixture/1.0'
  in_scope:
  - pattern: manualonly.example
- id: fixture-none-published
  approved: true
  live: true
  automation: allowed
  rate_limit_basis: none_published
  rate_limit_quote: Do not DDoS or otherwise disrupt, interrupt or degrade our internal or external services.
  rate_limit_as_of: '2026-12-17'
  required_headers:
  - 'User-Agent: BugBountyCI-fixture/1.0'
  in_scope:
  - pattern: nonepublished.example
- id: fixture-none-published-bare
  approved: true
  live: true
  automation: allowed
  rate_limit_basis: none_published
  required_headers:
  - 'User-Agent: BugBountyCI-fixture/1.0'
  in_scope:
  - pattern: nonepublishedbare.example
- id: fixture-unread-named
  approved: true
  live: true
  automation: unknown
  rate_limit_basis: unread
  required_headers:
  - 'User-Agent: BugBountyCI-fixture/1.0'
  in_scope:
  - pattern: unreadnamed.example
- id: fixture-header-unknown
  approved: true
  live: true
  automation: allowed
  rate_limit_rps: 5
  rate_limit_basis: published
  required_headers:
  - 'User-Agent: BugBountyCI-fixture/1.0'
  required_headers_unknown:
  - 'X-fixture-Username: the researcher handle; not held'
  in_scope:
  - pattern: headerunknown.example
- id: fixture-silent
  approved: true
  live: true
  automation: allowed
  rate_limit_basis: silent
  rate_limit_terms_searched:
  - rate limit
  - automated tooling
  rate_limit_as_of: '2026-12-17'
  required_headers:
  - 'User-Agent: BugBountyCI-fixture/1.0'
  in_scope:
  - pattern: silent.example
- id: fixture-silent-bare
  approved: true
  live: true
  automation: allowed
  rate_limit_basis: silent
  required_headers:
  - 'User-Agent: BugBountyCI-fixture/1.0'
  in_scope:
  - pattern: silentbare.example
- id: fixture-quote-no-basis
  approved: true
  live: true
  automation: allowed
  rate_limit_quote: Do not DDoS or otherwise disrupt our services.
  rate_limit_as_of: '2026-12-17'
  required_headers:
  - 'User-Agent: BugBountyCI-fixture/1.0'
  in_scope:
  - pattern: quotenobasis.example
"""

fails = 0


def ok(name):
    print(f"PASS  {name}")


def no(name, detail=""):
    global fails
    fails += 1
    print(f"FAIL  {name}{(': ' + detail) if detail else ''}")


def main():
    tmp = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    tmp.write(FIXTURE)
    tmp.close()
    auth = tmp.name
    try:
        # 1 an unrecorded live programme - refused, and the refusal says unread rather than "no limit"
        try:
            g.headers_for("unrecorded.example", authority=auth)
            no("unrecorded programme refused", "it was allowed")
        except g.ScopeTermsError as e:
            if "unread" in str(e):
                ok("unrecorded programme refused, and the refusal says unread")
            else:
                no("unrecorded programme refused", str(e))

        # 2 outside the authority
        try:
            g.headers_for("not-in-authority.example", authority=auth)
            no("host outside the authority refused", "it was allowed")
        except g.ScopeTermsError:
            ok("host outside the authority refused")

        # 3 recorded terms come back exactly
        h = g.headers_for("https://recorded.example/x?y=1", {"Accept": "*/*"}, authority=auth)
        if h.get("User-Agent") == "BugBountyCI-fixture/1.0" and h.get("X-Fixture") == "one" \
                and h.get("Accept") == "*/*":
            ok("recorded terms returned exactly")
        else:
            no("recorded terms returned exactly", repr(h))
        if g.pace("recorded.example", authority=auth) == 2.0:
            ok("recorded rate returned")
        else:
            no("recorded rate returned")

        # 4 a prose User-Agent
        try:
            g.headers_for("prose.example", authority=auth)
            no("prose User-Agent refused", "it was sent")
        except g.ScopeTermsError:
            ok("prose User-Agent refused")

        # 5 a rate with no headers
        try:
            g.headers_for("rateonly.example", authority=auth)
            no("rate-only programme refused", "it was allowed")
        except g.ScopeTermsError:
            ok("rate-only programme refused")

        # 6 cannot check is exit 2, not 0
        r = subprocess.run([sys.executable, os.path.join(HERE, "scope_guard.py"),
                            "--check", "https://recorded.example/", "--authority", "/nonexistent.yaml"],
                           capture_output=True, text=True)
        if r.returncode == 2:
            ok("unreadable authority exits 2")
        else:
            no("unreadable authority exits 2", f"exit {r.returncode}")

        # 7 the CLI allows a recorded host and refuses an unrecorded one
        r = subprocess.run([sys.executable, os.path.join(HERE, "scope_guard.py"),
                            "--check", "https://recorded.example/", "--authority", auth],
                           capture_output=True, text=True)
        (ok if r.returncode == 0 else no)("CLI allows a recorded host")
        r = subprocess.run([sys.executable, os.path.join(HERE, "scope_guard.py"),
                            "--check", "https://unrecorded.example/", "--authority", auth],
                           capture_output=True, text=True)
        (ok if r.returncode == 1 else no)("CLI refuses an unrecorded host")

        # 8 a programme whose own words forbid automation is refused on automation, not on the empty rate field
        try:
            g.headers_for("manualonly.example", authority=auth)
            no("manual_only refused", "it was allowed")
        except g.ScopeTermsError as e:
            if "manual_only" in str(e) and "rate_limit_rps" not in str(e):
                ok("manual_only refused on automation, not on pacing")
            else:
                no("manual_only refused on automation, not on pacing", str(e))

        # 9 a programme that publishes no number, with the words that say so, is paced at the estate default
        try:
            paced = g.pace("nonepublished.example", authority=auth)
            t = g.require_terms("nonepublished.example", authority=auth)
            if paced == g.DEFAULT_RPS and "estate default" in (t.get("paced_by") or ""):
                ok("none_published paced at the estate default")
            else:
                no("none_published paced at the estate default", repr((paced, t.get("paced_by"))))
            g.headers_for("nonepublished.example", authority=auth)
            ok("none_published passes the header gate too")
        except g.ScopeTermsError as e:
            no("none_published paced at the estate default", str(e))

        # 10 the same claim with no quote and no date is refused: the words are the evidence
        try:
            g.headers_for("nonepublishedbare.example", authority=auth)
            no("none_published without quote and date refused", "it was allowed")
        except g.ScopeTermsError as e:
            if "quote and date" in str(e):
                ok("none_published without quote and date refused")
            else:
                no("none_published without quote and date refused", str(e))

        # 15 a header whose value is not held refuses the run, by name, even with a published rate
        try:
            g.headers_for("headerunknown.example", authority=auth)
            no("unknown header value refused", "it was allowed")
        except g.ScopeTermsError as e:
            v = g.state("headerunknown.example", authority=auth)
            if "X-fixture-Username" in str(e) and v["state"] == "header_unknown":
                ok("unknown header value refused by name")
            else:
                no("unknown header value refused", repr((str(e), v["state"])))

        # 13 a policy that says nothing, with the search that found nothing, is paced like none_published
        try:
            paced = g.pace("silent.example", authority=auth)
            v = g.state("silent.example", authority=auth)
            if paced == g.DEFAULT_RPS and v["state"] == "silent" and v["allowed"]:
                ok("silent paced at the estate default, and the state says silent")
            else:
                no("silent paced at the estate default, and the state says silent", repr((paced, v)))
        except g.ScopeTermsError as e:
            no("silent paced at the estate default, and the state says silent", str(e))

        # 14 silent with no list of terms searched is unread: "we looked" has to say where
        try:
            g.headers_for("silentbare.example", authority=auth)
            no("silent without terms searched refused", "it was allowed")
        except g.ScopeTermsError as e:
            if "terms searched" in str(e):
                ok("silent without terms searched refused")
            else:
                no("silent without terms searched refused", str(e))

        # 12 words without a basis are not a basis: the state is unread, whatever the quote says
        try:
            g.headers_for("quotenobasis.example", authority=auth)
            no("a quote with no basis refused as unread", "it was allowed")
        except g.ScopeTermsError as e:
            if "unread" in str(e):
                ok("a quote with no basis refused as unread")
            else:
                no("a quote with no basis refused as unread", str(e))

        # 11 a programme recorded unread is refused by name
        try:
            g.headers_for("unreadnamed.example", authority=auth)
            no("named unread refused", "it was allowed")
        except g.ScopeTermsError as e:
            if "unread" in str(e):
                ok("named unread refused")
            else:
                no("named unread refused", str(e))
    finally:
        os.unlink(auth)
    print()
    print("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
