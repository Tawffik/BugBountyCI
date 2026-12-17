#!/usr/bin/env python3
"""scope_guard - the gate every request to a programme host passes before it is sent.

Why this exists. `scope/authoritative_scope.yaml` records, per programme, the pacing the owner
approved (`rate_limit_rps`) and the headers the programme's own policy requires
(`required_headers`). Nothing read either field before a request went out: every probe script
carried its own hardcoded User-Agent, so a programme whose policy says "User-Agent must contain X,
under five requests a second" was probed with a different agent at an unmeasured rate.

An empty field is not "none required". It is "not recorded", and that difference decides whether a
request is allowed. So this module refuses rather than defaulting:

  host not in the authority                   -> refuse
  programme recorded manual_only              -> refuse: the policy forbids the run, at any rate
  programme recorded rate_limit_basis unread  -> refuse, saying unread and not "no limit"
  basis silent without the terms searched     -> refuse as unread: "we looked" needs to say where
  basis silent, terms and date there          -> allow, paced like none_published
  basis none_published without quote and date -> refuse: the claim has nothing behind it
  basis none_published, quote and date there  -> allow, paced at the estate default (DEFAULT_RPS)
  programme with a published rate             -> allow, at that rate
  a required header whose value is not held    -> refuse, naming the header (a placeholder is worse)
  programme with no required_headers          -> refuse, naming the programme and the field
  no User-Agent among the required headers    -> refuse
  a User-Agent that is a description          -> refuse (a value that cannot be sent verbatim is
                                                 not a value; the test is a space with no "/",
                                                 which real agent strings all carry)

Use it at the request site, not earlier:

    from scope_guard import headers_for, pace
    headers = headers_for(url, {"Accept": "*/*"})   # raises ScopeTermsError
    pace(url)                                        # raises ScopeTermsError; returns rps
    ... send the request with those headers ...

`headers_for` never returns a default agent. A probe that cannot get one from the authority does not
run, and a caller that catches ScopeTermsError to carry on is choosing to probe a programme whose
terms are unknown - not a decision this module makes for it.

CLI, for the shell pipeline and for the self-test:

    python3 scripts/scope_guard.py --check https://api.example.com/x   # 0 allowed, 1 refused, 2 cannot check
    python3 scripts/scope_guard.py --show  https://api.example.com/x   # the terms as JSON
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
import urllib.parse

# The pacing for a programme whose own policy publishes no number. It is not a published limit and is never
# recorded as one: it is the estate default, applied only where `rate_limit_basis` says none was published and the
# words that say so are recorded beside it. A programme that publishes a number is paced at its number.
DEFAULT_RPS = 0.5

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scope"))
import scope_paths  # noqa: E402


def authority_path() -> str:
    """The authority lives outside the repository; see scope/scope_paths.py."""
    return scope_paths.authority()


class ScopeTermsError(RuntimeError):
    """The authority does not carry usable request terms for this host.

    `state` is the reason as a word, so a second reader of these terms reports the same state the guard decided
    instead of matching on the sentence: not_in_authority, manual_only, unread, no_pacing, no_headers,
    header_shape, prose_user_agent, no_user_agent.
    """

    def __init__(self, message, state="refused"):
        super().__init__(message)
        self.state = state


def _check_lanes():
    spec = importlib.util.spec_from_file_location(
        "check_lanes", os.path.join(HERE, "..", "scope", "check_lanes.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def host_of(target: str) -> str:
    """Accept a URL, a host or host:port and return the bare lower-case host."""
    t = str(target).strip()
    if "://" in t:
        t = urllib.parse.urlsplit(t).hostname or ""
    else:
        t = t.split("/")[0].split(":")[0]
    return t.lower().rstrip(".")


def terms(target: str, authority: str | None = None) -> dict:
    authority = authority or authority_path()
    """The authority's terms for a host, unmodified. No defaults are applied.

    A programme id is accepted where a host is not given, and that is not a convenience: 2026-12-17, the scheduled
    hunt dispatched `target=ifood` - the programme the marker names - and this module answered `ifood: not in the
    authority`, because `ifood` is not a host and the terms belong to the programme. The user agent a run must send is
    the programme's term, not the host's, so an id that resolves to an entry with `required_headers` is a legitimate
    lookup and the run that dies for want of one is a run the estate approved.
    """
    h = host_of(target)
    info = _check_lanes().limits_for(h, authority)
    if not (info.get("programs") or []) and "." not in h:
        by_id = _terms_by_programme(h, authority)
        if by_id:
            info = by_id
    return {"host": h, "programs": info.get("programs") or [],
            "rate_limit_rps": info.get("rate_limit_rps"),
            "required_headers": list(info.get("required_headers") or []),
            "rate_limit_basis": info.get("rate_limit_basis"),
            "rate_limit_quote": info.get("rate_limit_quote"),
            "rate_limit_as_of": info.get("rate_limit_as_of"),
            "rate_limit_note": info.get("rate_limit_note"),
            "rate_limit_terms_searched": info.get("rate_limit_terms_searched"),
            "required_headers_unknown": list(info.get("required_headers_unknown") or []),
            "automation": info.get("automation")}


def _terms_by_programme(pid: str, authority: str) -> dict:
    """The terms for a programme id, when the caller passed an id instead of a host.

    Read from the same authority the host path reads, and only by exact id or by a `records` entry naming it - never by
    a prefix or a fuzzy match, because a near-miss here would attach one programme's user agent to another's requests.
    """
    try:
        import yaml
        doc = yaml.safe_load(open(authority, encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001 - an unreadable authority is "not found", and the caller refuses on that
        return {}
    for e in doc.get("programs") or []:
        if e.get("id") == pid or pid in (e.get("records") or []):
            return {"programs": [e.get("id") or pid],
                    "rate_limit_rps": e.get("rate_limit_rps"),
                    "required_headers": list(e.get("required_headers") or [])}
    return {}


def require_terms(target: str, authority: str | None = None) -> dict:
    authority = authority or authority_path()
    """The terms for a host, or ScopeTermsError. Never returns a default."""
    t = terms(target, authority)
    h, programs = t["host"], t["programs"]
    if not programs:
        raise ScopeTermsError(f"{h}: not in the authority - refusing", state="not_in_authority")
    label = ", ".join(programs)
    if t.get("automation") == "manual_only":
        raise ScopeTermsError(
            f"{h}: {label} is manual_only - {_quote(t)} No automated run, at any rate: the programme's own "
            f"words forbid the thing, and a slow scan is still the thing.", state="manual_only")
    unknown = list(t.get("required_headers_unknown") or [])
    if unknown:
        raise ScopeTermsError(
            f"{h}: {label} requires a header whose value this estate does not hold: {'; '.join(unknown)}. "
            f"A placeholder in an identification header identifies nobody, so the run is refused until the value "
            f"is recorded.", state="header_unknown")
    basis = t.get("rate_limit_basis") or ("published" if t["rate_limit_rps"] is not None else "unread")
    if basis == "unread":
        raise ScopeTermsError(
            f"{h}: {label} records rate_limit_basis unread - its policy has not been read, and unread is not "
            f"'no limit'. Read the programme's own page, then record the basis, the quote and the date in "
            f"scope/authoritative_scope.yaml before probing.", state="unread")
    if basis == "silent" and not (t.get("rate_limit_terms_searched") and t.get("rate_limit_as_of")):
        raise ScopeTermsError(
            f"{h}: {label} records rate_limit_basis silent with no list of terms searched and the date. A policy "
            f"that says nothing cannot be quoted, so what stands in for the quote is the search that found nothing; "
            f"without it the basis is unread.", state="unread")
    if basis == "none_published":
        if not (t.get("rate_limit_quote") and t.get("rate_limit_as_of")):
            raise ScopeTermsError(
                f"{h}: {label} records rate_limit_basis none_published with no quote and date. A claim that a "
                f"policy publishes no number is only as good as the words it was read from; record both, or the "
                f"basis is unread.", state="unread")
    if basis in ("none_published", "silent"):
        # The programme publishes no number. If the owner recorded a pacing anyway, that pacing stands - the guard
        # does not change a number someone chose. Otherwise the estate default applies, and the terms say so.
        if t["rate_limit_rps"] is None:
            t = dict(t, rate_limit_rps=DEFAULT_RPS,
                     paced_by=f"estate default {DEFAULT_RPS} rps, {basis.replace('_', ' ')}")
        else:
            t = dict(t, paced_by=f"the owner's recorded pacing, {basis.replace('_', ' ')}")
    elif t["rate_limit_rps"] is None:
        raise ScopeTermsError(
            f"{h}: {label} records no rate_limit_rps and no basis. Record the pacing the policy allows, or the "
            f"basis that says it publishes none, in scope/authoritative_scope.yaml before probing; an empty "
            f"field is not 'no limit'.", state="no_pacing")
    if not t["required_headers"]:
        raise ScopeTermsError(
            f"{h}: {label} records no required_headers. Record what the programme's policy "
            f"requires in scope/authoritative_scope.yaml before probing; an empty field is not "
            f"'none required'.", state="no_headers")
    return t


def _quote(t: dict) -> str:
    """The programme's own words, with the date they were read, for a refusal to show its work."""
    quote = (t.get("rate_limit_quote") or "").strip()
    as_of = (t.get("rate_limit_as_of") or "").strip()
    if not quote:
        return "(no quote recorded)"
    return f'"{quote}"' + (f" (read {as_of})" if as_of else "") + "."


def _split_header(entry: str):
    if ":" not in entry:
        return None
    name, _, value = entry.partition(":")
    return name.strip(), value.strip()


def headers_for(target: str, base: dict | None = None, authority: str | None = None) -> dict:
    authority = authority or authority_path()
    """Headers to send, taken from the authority. Raises rather than defaulting."""
    t = require_terms(target, authority)
    out = dict(base or {})
    ua = None
    for entry in t["required_headers"]:
        pair = _split_header(entry)
        if not pair:
            raise ScopeTermsError(f"{t['host']}: required_headers entry {entry!r} is not 'Name: value'", state="header_shape")
        name, value = pair
        if not value:
            raise ScopeTermsError(f"{t['host']}: required header {name!r} has no value recorded", state="header_shape")
        if name.lower() == "user-agent":
            if " " in value and "/" not in value:
                raise ScopeTermsError(
                    f"{t['host']}: the recorded User-Agent {value!r} is a description, not a value "
                    f"that can be sent. Record the literal string the policy names.", state="prose_user_agent")
            ua = value
        out[name] = value
    if ua is None:
        raise ScopeTermsError(
            f"{t['host']}: required_headers records no User-Agent, and a request without one from "
            f"the authority does not run.", state="no_user_agent")
    out["User-Agent"] = ua
    return out


def pace(target: str, authority: str | None = None) -> float:
    authority = authority or authority_path()
    """Requests per second the owner approved for this host. Raises rather than defaulting."""
    return float(require_terms(target, authority)["rate_limit_rps"])


def state(target: str, authority: str | None = None) -> dict:
    """The guard's verdict for a host, as data.

    This is what a report should print. A second implementation of these rules - a report that decides for itself
    which programmes pass - drifts the moment the rule changes, and 2026-12-17 it did: the terms report still counted
    a literal rate_limit_rps and a literal User-Agent and so refused three programmes the guard had begun allowing.
    One rule, one reader.
    """
    authority = authority or authority_path()
    try:
        t = require_terms(target, authority)
    except ScopeTermsError as e:
        return {"host": host_of(target), "allowed": False, "state": getattr(e, "state", "refused"),
                "rps": None, "paced_by": None, "programs": [], "quote": None, "as_of": None,
                "terms_searched": None,
                "message": str(e)}
    return {"host": t["host"], "allowed": True,
            "state": t.get("rate_limit_basis") or "published",
            "rps": t["rate_limit_rps"], "paced_by": t.get("paced_by"),
            "programs": t["programs"], "quote": t.get("rate_limit_quote"),
            "as_of": t.get("rate_limit_as_of"), "terms_searched": t.get("rate_limit_terms_searched"),
            "message": None}


def headers_or_exit(target: str, base: dict | None = None, authority: str | None = None) -> dict:
    authority = authority or authority_path()
    """headers_for, but a refusal ends the process with exit 3.

    Probe scripts use this so a refusal cannot be swallowed by a broad `except` and read as
    "no result": a stage that did not run must not look like a stage that found nothing.
    """
    try:
        return headers_for(target, base, authority)
    except ScopeTermsError as e:
        print(f"REFUSED {e}", file=sys.stderr)
        raise SystemExit(3)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", metavar="URL")
    ap.add_argument("--show", metavar="URL")
    ap.add_argument("--user-agent", metavar="URL",
                    help="print the User-Agent the programme's terms require for this host, or refuse (exit 1)")
    ap.add_argument("--authority", default=None)
    a = ap.parse_args()
    if a.user_agent:
        # The workflow resolves the one user agent it will send from here, before any request. A programme that
        # records no User-Agent refuses rather than letting the run fall back to a browser string: a run without the
        # programme's UA breaks its testing rules, and a ban is permanent.
        try:
            print(headers_for(a.user_agent, authority=a.authority)["User-Agent"])
            return 0
        except ScopeTermsError as e:
            print(f"REFUSED {e}", file=sys.stderr)
            return 1
    if not a.check and not a.show:
        ap.print_usage(sys.stderr)
        return 2
    try:
        if a.show:
            print(json.dumps(require_terms(a.show, a.authority), indent=2))
        else:
            h = headers_for(a.check, authority=a.authority)
            print(json.dumps({"allowed": True, "host": host_of(a.check),
                              "headers": sorted(h), "rps": pace(a.check, a.authority)}))
        return 0
    except ScopeTermsError as e:
        print(f"REFUSED {e}", file=sys.stderr)
        return 1
    except Exception as e:  # cannot check is not a pass
        print(f"CANNOT CHECK {type(e).__name__}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
