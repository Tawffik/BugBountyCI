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
        # 1 an unrecorded live programme
        try:
            g.headers_for("unrecorded.example", authority=auth)
            no("unrecorded programme refused", "it was allowed")
        except g.ScopeTermsError:
            ok("unrecorded programme refused")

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
    finally:
        os.unlink(auth)
    print()
    print("ALL PASS" if fails == 0 else f"{fails} FAILURE(S)")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
