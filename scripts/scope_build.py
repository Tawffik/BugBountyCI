#!/usr/bin/env python3
"""Build scope/authoritative_scope.yaml from the owner's approvals and the per-programme records.

The authority has two inputs and only two:

  scope/approvals.yaml                     hand-maintained: what the owner approved, the deny list,
                                           the pacing. This is the only part a person edits.
  bounty-targets/programmes/<slug>/scope.json
                                           the record: the programme's own published scope, read and
                                           written down by a lane. The single source of truth for what
                                           a programme contains.

Everything in scope/authoritative_scope.yaml is generated from those two. A hand edit there is
overwritten on the next build and is a finding, not a change.

  # rebuild (needs both checkouts)
  python3 scripts/scope_build.py \
      --records ../bounty-targets/programmes \
      --records-ref "$(git -C ../bounty-targets rev-parse --short HEAD)"

  # gate: fail when an enabled pattern is not named by the record it claims to come from
  python3 scripts/scope_build.py --check --records ../bounty-targets/programmes

  # one-time: turn the previous hand-maintained authority into approvals.yaml
  python3 scripts/scope_build.py --migrate

What the build will not do: widen. A pattern is enabled only because an approval enables it. The
build adds no pattern of its own, and it refuses to write when an enabled pattern contradicts the
record it names (unless the approval carries an explicit exception with a reason).
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import sys

try:
    import yaml
except ImportError:  # pragma: no cover - the repo already depends on pyyaml for check_lanes
    raise SystemExit("pyyaml is required (scope/check_lanes.py imports it too)")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scope"))
import scope_paths  # noqa: E402


def authority_path() -> str:
    return scope_paths.authority()


def approvals_path() -> str:
    return scope_paths.approvals()

# A programme that asks for no particular agent still has to send one, and an empty field cannot be told apart
# from "nobody read the terms yet" - which is how 53 of 55 programmes came to have no User-Agent and no run could
# start on any of them (measurements/instruments/2026-12-16-ua-gate.md). The default is self-identifying and
# recorded, and the entry says which one it is so nobody reads a default as the programme's own requirement.
DEFAULT_UA = "BugBountyCI/1.0 (+https://github.com/Tawffik/BugBountyCI)"


def _header_name(header):
    """The header's name, in either shape the authority uses: "Name: value" or {name, value}.

    The live authority writes headers as strings ("User-Agent: Mozilla/5.0 ..."), and the first version of this
    function read only dicts - so it saw no User-Agent anywhere and appended the default to the two programmes that
    do record one. Reading only one of the two shapes is how a fix quietly overwrites the thing it was meant to
    preserve.
    """
    if isinstance(header, dict):
        return str(header.get("name") or "")
    if isinstance(header, str):
        return header.split(":", 1)[0].strip()
    return ""


def effective_headers(required_headers):
    """The headers a run will actually send, and where the User-Agent came from.

    A programme that names its own agent keeps it, byte for byte and in whatever shape and case the record used. A
    programme that names none gets DEFAULT_UA and says so, because "we recorded nothing" and "no agent is required"
    are different facts and only one of them can be acted on.
    """
    headers = list(required_headers or [])
    for h in headers:
        if _header_name(h).lower() == "user-agent":
            return headers, "programme"
    headers.append("User-Agent: %s" % DEFAULT_UA)
    return headers, "default-self-identifying"


# A record names hosts in three shapes: a host, a leading-dot wildcard (`*.ably.com`) and a
# dash wildcard (`*-realtime.ably.io`, which Ably's policy uses for its regional endpoints). The
# original pattern allowed only the first two, so the two dash wildcards in ably's record were
# parsed as nothing and the build reported the programme as "enabled but not named by its record"
# when its record named them on line 8 and 9 of its table. Found 2026-12-19.
HOST_RE = re.compile(r"^(?:\*\.|\*-|\*)?(?:[a-z0-9*][a-z0-9*-]*\.)+[a-z]{2,}$")


def is_host(token):
    """Whether a record's token is a host pattern, in any of the shapes records use.

    Three shapes are host patterns: a host (`ably.com`), a leading-dot wildcard (`*.ably.com`) and a wildcard
    inside or in front of a label (`*-realtime.ably.io`, `bugcrowd-*.cloud.mattermost.com`,
    `*affiliates.backend-capital.com`). The pattern used to accept only the first two, so every other shape
    was parsed as nothing and a record naming the host read as a record that does not.

    The guard matters as much as the pattern: `*.doctolib` is not a host, and a regex that lets a label be a
    bare `*` reads it as the host `doctolib` by taking `*` as a label and `doctolib` as the TLD. A bare `*`
    label is refused here, so a token only counts when every label carries a character.
    """
    if not HOST_RE.match(token):
        return False
    body = token[2:] if (token.startswith("*.") or token.startswith("*-")) else token.lstrip("*")
    if "." not in body:
        return False          # `*.doctolib` is a token, not a host: stripping the wildcard leaves no TLD
    labels = body.split(".")
    if any(l in ("", "*") or l.startswith("-") for l in labels):
        return False
    return all(re.match(r"^[a-z0-9*][a-z0-9*-]*$", l) for l in labels) and bool(re.search(r"[a-z0-9]", labels[-1]))
HOST_FIELDS = ("covers", "tier", "asset", "host", "url", "entity", "target")

# A token whose host is one of these and which carries a path names a repository or a store listing, not the
# code host or the store: `https://github.com/shopify/*` is shopify's source, `apps.apple.com/.../id123` is an
# app. Reading the host out of it makes github.com an in-scope host for every programme that publishes a repo,
# and a queue row naming github.com would then pass a gate that should have refused it. The asset in those
# cells is the repo or the app, and the gate matches those by name.
SOURCE_OR_LISTING_HOSTS = {
    "github.com", "gitlab.com", "bitbucket.org", "codeberg.org",
    "apps.apple.com", "play.google.com", "chromewebstore.google.com",
    "microsoftedge.microsoft.com", "addons.mozilla.org",
}


def names_a_route(token):
    """Whether the token carries a path on a host that only ever holds repositories or store listings."""
    probe = token
    if "://" in probe:
        probe = re.sub(r"^[a-z]+://", "", probe)
    if "/" not in probe:
        return False
    return probe.split("/")[0].lower() in SOURCE_OR_LISTING_HOSTS


# ----------------------------------------------------------------------------- records

def record_hosts(path):
    """Hosts a record names, and whether it names any at all.

    Returns (hosts, kind) where kind is "hosts" when the record names hosts and "no_hosts" when it
    only describes clusters, brands or prose. A record that names no host cannot verify anything,
    and the build says so rather than treating it as agreement.
    """
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    hosts = [h.lower() for h in (data.get("in_scope_hosts") or []) if isinstance(h, str)]
    for asset in data.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        for field in HOST_FIELDS:
            value = asset.get(field)
            if not isinstance(value, str):
                continue
            for token in re.split(r"[\s,;()\[\]<>\"']+", value):
                token = token.strip().rstrip(".,")
                if names_a_route(token):
                    continue      # a repository or a store listing, not a host: the asset is the repo or the app
                if "://" in token:
                    token = re.sub(r"^[a-z]+://", "", token).split("/")[0]
                token = token.split("/")[0].lower()
                if token.startswith(".") and is_host(token[1:]):
                    token = "*" + token
                if is_host(token):
                    hosts.append(token)
    hosts = sorted(set(hosts))
    return hosts, ("hosts" if hosts else "no_hosts")


def load_records(directory):
    records = {}
    if not directory or not os.path.isdir(directory):
        return records
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name, "scope.json")
        if os.path.isfile(path):
            hosts, kind = record_hosts(path)
            # A repo-relative path: the absolute one on the build box is not a fact about the estate.
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            declared = data.get("required_headers") or []
            records[name] = {"slug": name,
                             "path": os.path.join(os.path.basename(os.path.abspath(directory)), name, "scope.json"),
                             "hosts": hosts, "kind": kind,
                             "required_headers": [h for h in declared if isinstance(h, str) and h.strip()],
                             "platform": str(data.get("platform") or "").lower(),
                             "assets": [a for a in (data.get("assets") or []) if isinstance(a, dict)]}
    return records


def named_by(host, patterns):
    """A record names this host, or names a wildcard that covers it."""
    for p in patterns:
        if p == host:
            return True
        if p.startswith("*.") and fnmatch.fnmatch(host, p):
            return True
        # A wildcard names its own apex (owner's ruling, 2026-12-15): a record that names *.doctolib.com has named
        # doctolib.com, so an approval enabling the apex is named by its record rather than a defect.
        if p.startswith("*.") and host == p[2:]:
            return True
        if host.startswith("*.") and fnmatch.fnmatch(host, p):
            return True
    return False


# ----------------------------------------------------------------------------- approvals

def migrate(authority_path, out_path):
    """Turn the hand-maintained authority into approvals.yaml, without changing a single pattern."""
    with open(authority_path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    approvals = {
        "version": 1,
        "default_max_risk_tier": doc.get("default_max_risk_tier", "active_safe"),
        "programs": [],
    }
    for prog in doc.get("programs", []):
        approvals["programs"].append({
            "id": prog["id"],
            "approved": bool(prog.get("live")),
            "approved_by": prog.get("approved_by") or ("owner, relayed in chat" if prog.get("live") else None),
            "approved_on": prog.get("checked"),
            "evidence": prog.get("evidence"),
            "source": prog.get("source"),
            "rate_limit_rps": prog.get("rate_limit_rps"),
            "rate_limit_basis": prog.get("rate_limit_basis"),
            "rate_limit_quote": prog.get("rate_limit_quote"),
            "rate_limit_as_of": prog.get("rate_limit_as_of"),
            "rate_limit_note": prog.get("rate_limit_note"),
            "rate_limit_terms_searched": prog.get("rate_limit_terms_searched"),
            "automation": prog.get("automation"),
            "required_headers": prog.get("required_headers") or [],
            "required_headers_unknown": prog.get("required_headers_unknown") or [],
            "records": [],          # filled by hand after the migration: which records this approval covers
            "records_missing": [],
            "enabled": [{"pattern": e["pattern"], "note": e.get("note", "")} for e in prog.get("in_scope", [])],
            "excluded": [{"pattern": e["pattern"], "note": e.get("note", "")} for e in prog.get("excluded", [])],
            "exceptions": [],
        })
    head = (
        "# The owner's approvals - the only hand-maintained part of the scope authority.\n"
        "#\n"
        "# scope/authoritative_scope.yaml is generated from this file plus the per-programme records in\n"
        "# Tawffik/bounty-targets (programmes/<slug>/scope.json). Edit this file, run\n"
        "# scripts/scope_build.py, and the authority follows.\n"
        "#\n"
        "# Per program:\n"
        "#   approved        whether the owner approved live traffic for it at all\n"
        "#   records         the record slugs this approval covers (facts come from the record)\n"
        "#   records_missing programmes covered by this approval that have no record yet - named, not dropped\n"
        "#   enabled         the patterns enabled for live traffic; each must be named by one of `records`\n"
        "#   excluded        the deny list, kept verbatim\n"
        "#   exceptions      an enabled pattern the record does not name, with the reason. An exception is a\n"
        "#                   finding for the owner, not a convenience.\n"
        "#   rate_limit_rps  the pacing the owner approved; the build never invents or changes one\n"
        "#   rate_limit_basis  published | none_published | unread - what the programme's page says about pacing.\n"
        "#                   `published` carries the number above; `none_published` carries the quote and the date\n"
        "#                   it was read and is paced at the estate default; `unread` is refused by name until\n"
        "#                   someone reads it.\n"
        "#   rate_limit_quote, rate_limit_as_of  the programme's own words and the date they were read\n"
        "#   automation      manual_only | allowed | unknown - what the page says about automated testing, which\n"
        "#                   is a separate question from pacing: a policy can allow automation and publish no\n"
        "#                   rate at all\n"
    )
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(head)
        yaml.safe_dump(approvals, fh, sort_keys=False, allow_unicode=True, width=100)
    return approvals


# ----------------------------------------------------------------------------- build

def class_word(host, record):
    """The class word a record gives this host, and which kind of word it is.

    Two platforms, two meanings. An Intigriti record carries `tier` and the word is a brand cluster ("ICI PARIS XL");
    a HackerOne record carries `type` and the word is an asset type ("URL", "Domain", "Mobile application"). One field
    holding both would be a word doing two jobs, so the pack records the word and the kind beside it.
    """
    platform = (record or {}).get("platform") or ""
    field = "tier" if "intigriti" in platform else "type"
    kind = "brand_cluster" if field == "tier" else "asset_type"
    for asset in (record or {}).get("assets") or []:
        word = asset.get(field)
        if not isinstance(word, str) or not word.strip():
            continue
        patterns = []
        for value in (asset.get("covers"), asset.get("identifier")):
            if isinstance(value, str):
                patterns += [tok.strip().rstrip(".,").lower() for tok in re.split(r"[\s,;()\[\]<>\"']+", value)]
        patterns = [p for p in patterns if p]
        if named_by(host, patterns) or host in patterns:
            word = word.strip()
            # The word itself decides what kind it is, because the records already use one field for two things:
            # "Tier 5", "Tier 5 wildcard" and "Wildcard" are priced tiers, "Marionnaud" and "ICI PARIS XL" are brand
            # clusters, and "Tier not rendered" is neither - it is the page saying it did not render, and it travels
            # as its own kind rather than being passed off as a class.
            if kind == "brand_cluster":
                low = word.lower()
                if "not rendered" in low:
                    kind = "tier_not_rendered"
                elif low.startswith("tier") or low.startswith("wildcard"):
                    kind = "priced_tier"
            return word, kind
    return None, None


THIRD_STATE_BASELINE = os.path.join(ROOT, "docs", "SCOPE-THIRD-STATE-BASELINE.json")


def third_state_findings(states, path=None):
    """A record host the approval neither enables nor excludes, refused unless a dated baseline carries it.

    The state is old and, for a few programmes, normal: a record names more than the owner chose to enable. What is
    refused is a NEW one appearing without a decision, and an entry that has stopped being true - the same shape as
    the dataflow baseline, because a check that is red from the day it is written is indistinguishable from no check.
    """
    path = path or THIRD_STATE_BASELINE
    today = dt.date.today()
    try:
        with open(path, encoding="utf-8") as fh:
            base = json.load(fh)
    except FileNotFoundError:
        return ["third-state baseline not found at %s: %d record host(s) cannot be judged" % (path, len(states))]
    entries = {(e.get("programme"), e.get("host")): e for e in base.get("entries") or []}
    out = []
    for programme, host in states:
        entry = entries.get((programme, host))
        if entry is None:
            out.append("%s: the record names %s and the approval neither enables nor excludes it - enable it, "
                       "exclude it with a reason, or carry it in docs/SCOPE-THIRD-STATE-BASELINE.json with the "
                       "reason it stays off" % (programme, host))
            continue
        if not str(entry.get("reason") or "").strip():
            out.append("%s: the baseline entry for %s carries no reason" % (programme, host))
        try:
            review = dt.date.fromisoformat(str(entry.get("review")))
        except ValueError:
            out.append("%s: the baseline entry for %s has no review date" % (programme, host))
            continue
        if review < today:
            out.append("%s: the baseline entry for %s is past its review date (%s)" % (programme, host, review))
    current = set(states)
    for key in sorted(entries):
        if key not in current:
            out.append("%s: the baseline carries %s, which is no longer a third state - remove the entry"
                       % (key[0], key[1]))
    return out


def entries_without_status(approvals_path):
    """Approval entries that carry no `status` field.

    `status` is the field the authority publishes and every lane reads. It was being derived from `approved`, so an
    entry that never said what it is read as approved whenever the boolean said true - silence reading as a value, in
    the one field where the wrong reading authorises a request. On 2026-12-19 fifteen entries had no status and eleven
    of them were being published as approved on that derivation alone. The derivation stays as a last resort so a
    refusal can name every offender at once, but a build that has to use it refuses.
    """
    with open(approvals_path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return [p.get("id") for p in data.get("programs") or [] if "status" not in p]


def build(approvals_path, records_dir, records_ref=None):
    with open(approvals_path, encoding="utf-8") as fh:
        approvals = yaml.safe_load(fh)
    records = load_records(records_dir)

    out_programs, findings, covered_slugs = [], [], set()
    third_states = []
    for prog in approvals.get("programs", []):
        approved = bool(prog.get("approved"))
        if "status" not in prog:
            findings.append(
                "%s: approval entry has no status field - write one (approved / not_approved / closed / fixture). "
                "Silence is not a value, and this is the field a lane reads before it sends" % prog.get("id"))
        slugs = list(prog.get("records") or [])
        missing = list(prog.get("records_missing") or [])
        covered_slugs.update(slugs)
        covered_slugs.update(missing)

        record_hosts_all, record_notes, record_headers = [], {}, []
        for slug in slugs:
            rec = records.get(slug)
            if rec is None:
                findings.append(f"{prog['id']}: record '{slug}' does not exist")
                continue
            record_hosts_all += rec["hosts"]
            record_headers += rec.get("required_headers") or []
            record_notes[slug] = {"path": rec["path"], "hosts": len(rec["hosts"]), "kind": rec["kind"]}
        record_hosts_all = sorted(set(record_hosts_all))

        exception_patterns = {e["pattern"] for e in prog.get("exceptions") or []}
        enabled = [e["pattern"] for e in prog.get("enabled") or []]

        unverifiable = [s for s in slugs if records.get(s, {}).get("kind") == "no_hosts"]
        drift = []
        if approved and record_hosts_all:
            for pattern in enabled:
                if pattern in exception_patterns:
                    continue
                if not named_by(pattern, record_hosts_all):
                    drift.append(pattern)
        excluded_patterns = {e["pattern"] for e in prog.get("excluded") or []}
        not_enabled = [h for h in record_hosts_all
                       if not named_by(h, enabled) and h not in excluded_patterns]
        # A record host the approval neither enables nor excludes is a third state: in scope by the programme's own
        # words, off by our silence, and nothing in the file says which. Counted here so the gate can refuse a new one
        # against a dated baseline (D-36). An approval that enables nothing is a different, already stated state -
        # "approved, and nothing enabled" - and is not this.
        if approved and enabled and record_hosts_all:
            for host in record_hosts_all:
                if not named_by(host, enabled) and host not in excluded_patterns:
                    third_states.append((prog["id"], host))

        if drift:
            findings.append(
                "%s: enabled but not named by its record: %s" % (prog["id"], ", ".join(drift)))

        # Absence is a failure, not a pass. An approval that carries an enabled set and
        # no record cannot be checked against anything, so every check in the estate
        # passed it by not reading it - the shape that hid coinbase, paypal and slack
        # until 2026-12-19. An offline fixture is not live traffic and is exempt.
        if approved and enabled and not slugs and not prog.get("fixture"):
            findings.append(
                "%s: approved with %d enabled pattern(s) and no record - absence is a failure, not a pass"
                % (prog["id"], len(enabled)))
        if approved and enabled and slugs and not record_hosts_all and not prog.get("fixture"):
            findings.append(
                "%s: approved with %d enabled pattern(s) and its record names no host - nothing to check against"
                % (prog["id"], len(enabled)))

        entry = {
            "id": prog["id"],
            "approved": approved,
            "live": approved,
            # The entry's own status wins. The derivation below it is what used to stand in for a missing one, and a
            # build that has to fall back to it refuses before writing (see entries_without_status).
            "status": (prog.get("status")
                       or ("fixture" if prog.get("fixture") else ("approved" if approved else "not_approved (entry says no)"))),
            "evidence": prog.get("evidence"),
            "approval": {
                "by": prog.get("approved_by"),
                "on": prog.get("approved_on"),
                "evidence": prog.get("evidence"),
            },
            "source": prog.get("source"),
            "records": slugs,
        }
        if missing:
            entry["records_missing"] = missing
        if record_notes:
            entry["record_detail"] = record_notes
        if unverifiable:
            entry["verification"] = "unverifiable_from_record"
            entry["verification_note"] = (
                "the record names clusters, brands or prose and no host, so no enabled pattern can be "
                "checked against it; %s" % ", ".join(unverifiable))
        if prog.get("rate_limit_rps") is not None:
            entry["rate_limit_rps"] = prog["rate_limit_rps"]
        # The basis, the words it was read from and the date, and the programme's own verdict on automation. A
        # number without its basis cannot be told from the estate default, and `unread` without a name cannot be
        # told from `none published` - the two states this field used to carry at once.
        for field in ("rate_limit_basis", "rate_limit_quote", "rate_limit_as_of", "rate_limit_note",
                      "rate_limit_terms_searched", "automation", "required_headers_unknown"):
            if prog.get(field) is not None:
                entry[field] = prog[field]
        # D-34: the record states what the programme's rules require and the approval states what we send. The
        # authority is what gets sent, so a requirement the approval does not carry is added here rather than
        # dropped - and it is named, so a reader can tell an approval's own header from one the record forced in.
        declared = list(prog.get("required_headers") or [])
        seen = {_header_name(h).lower() for h in declared}
        from_record, disagree = [], []
        for header in record_headers:
            name = _header_name(header).lower()
            if name in seen:
                current = next((h for h in declared if _header_name(h).lower() == name), "")
                # A record that names the header without a value ("X-intigriti-Username") states a requirement and
                # not a value; only a record that carries a value can disagree with what the approval sends.
                if ":" in header and current.strip() != header.strip():
                    disagree.append({"sent": current, "required": header})
                continue
            declared.append(header)
            seen.add(name)
            from_record.append(header)
        headers, ua_source = effective_headers(declared)
        entry["required_headers"] = headers
        entry["user_agent_source"] = ua_source
        if from_record:
            entry["required_headers_from_record"] = from_record
        if disagree:
            entry["required_headers_disagree"] = disagree
        if approved and record_hosts_all:
            entry["record_hosts"] = record_hosts_all
        if approved and not_enabled:
            entry["not_enabled_from_record"] = not_enabled
        if not approved:
            entry["note"] = ("The record is not an approval. Every host this programme's record names is "
                             "refused by the gate until the owner approves it.")
            if record_hosts_all:
                entry["record_hosts"] = record_hosts_all
        if prog.get("enabled"):
            entry["in_scope"] = []
            recs = [records[s] for s in slugs if s in records]
            for e in prog["enabled"]:
                item = {"pattern": e["pattern"], "note": e.get("note", "")}
                word, kind = None, None
                for rec in recs:
                    word, kind = class_word(e["pattern"], rec)
                    if word:
                        break
                carries = any(isinstance(a.get("tier") or a.get("type"), str)
                              for rec in recs for a in (rec.get("assets") or []))
                if word:
                    item["asset_class"], item["class_kind"] = word, kind
                elif carries:
                    # Not a finding yet: 85 enabled patterns have no class word in their record, and a refusal that
                    # fires on all of them from the day it is written is the always-red shape. It is marked, so the
                    # gap is visible and countable, and L-20 carries the dated baseline that turns it into a refusal.
                    item["class_missing"] = True
                entry["in_scope"].append(item)
        else:
            entry["in_scope"] = []
        if prog.get("excluded"):
            entry["excluded"] = [{"pattern": e["pattern"], "note": e.get("note", "")}
                                 for e in prog["excluded"]]
        if prog.get("disabled_by_ruling"):
            entry["disabled_by_ruling"] = [
                {"pattern": e["pattern"], "reason": e.get("reason", ""), "ruling": e.get("ruling", "")}
                for e in prog["disabled_by_ruling"]]
        if approved and not (prog.get("enabled") or []):
            entry["note"] = ("Approved, and nothing enabled: every pattern this approval carried is named by "
                             "no record, so the gate refuses all of them until a record and an approval agree.")
        if prog.get("exceptions"):
            entry["exceptions"] = [
                {"pattern": e["pattern"], "reason": e.get("reason", ""),
                 "owner_decision": e.get("owner_decision", "pending"), "raised": e.get("raised")}
                for e in prog["exceptions"]]
        out_programs.append(entry)

    # Every record the approvals do not name still appears, marked not approved. Nothing is dropped.
    for slug in sorted(records):
        if slug in covered_slugs:
            continue
        rec = records[slug]
        out_programs.append({
            "id": slug,
            "approved": False,
            "live": False,
            "status": "not_approved (no entry)",
            "records": [slug],
            "record_detail": {slug: {"path": rec["path"], "hosts": len(rec["hosts"]), "kind": rec["kind"]}},
            "record_hosts": rec["hosts"],
            "in_scope": [],
            "note": ("The record is not an approval. Every host this programme's record names is refused by "
                     "the gate until the owner approves it."),
        })

    doc = {
        "version": 2,
        "generated": {
            "by": "scripts/scope_build.py",
            "do_not_edit": "generated from scope/approvals.yaml + per-programme records; hand edits are overwritten",
            "records_dir": "Tawffik/bounty-targets/programmes",
            "records_ref": records_ref or "unrecorded",
            "records_read": len(records),
            "built_on": dt.date.today().isoformat(),
        },
        "default_max_risk_tier": approvals.get("default_max_risk_tier", "active_safe"),
        "programs": out_programs,
    }
    # Keep the two blocks the lanes write by hand, unchanged.
    with open(authority_path(), encoding="utf-8") as fh:
        previous = yaml.safe_load(fh)
    for key in ("non_host_assets", "pending_decision"):
        if key in previous:
            doc[key] = previous[key]
    return doc, findings, records, third_states


def render(doc, findings, records):
    head = [
        "# AUTHORITATIVE SCOPE - GENERATED FILE, DO NOT HAND-EDIT.",
        "#",
        "# Read by .github/workflows/zero-track-hunter.yml (the scope gate) and by SRA's ScopeGuard",
        "# through SCOPE_AUTHORITY_PATH. Rules: fail closed, not listed = denied, `excluded` beats",
        "# `in_scope`, no implicit wildcards.",
        "#",
        "# Built from two inputs and only two:",
        "#   scope/approvals.yaml                    the owner's approvals, deny list and pacing (hand-maintained)",
        "#   Tawffik/bounty-targets/programmes/*/scope.json",
        "#                                           the record: each programme's published scope, read and written down",
        "# Rebuild: python3 scripts/scope_build.py --records ../bounty-targets/programmes",
        "# A hand edit here is overwritten by the next build and is a finding, not a change.",
        "#",
        "# records_ref: %s   records read: %d   built: %s"
        % (doc["generated"]["records_ref"], doc["generated"]["records_read"], doc["generated"]["built_on"]),
        "",
    ]
    body = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100)
    return "\n".join(head) + body


def report(doc, records):
    approved = [p for p in doc["programs"] if p["approved"]]
    # The statuses the authority publishes are "not_approved (no entry)" and "not_approved (entry says no)"; an
    # equality against the bare word counted neither, so the report line read 0 refusals while 38 programmes were
    # refused. Counted by prefix so a new spelling cannot silently read as an approval.
    refused = [p for p in doc["programs"] if str(p["status"]).startswith("not_approved")]
    closed = [p for p in doc["programs"] if p["status"] == "closed"]
    fixtures = [p for p in doc["programs"] if p["status"] == "fixture"]
    unverifiable = [p for p in doc["programs"] if p.get("verification") == "unverifiable_from_record"]
    lines = [
        "programmes in the authority: %d" % len(doc["programs"]),
        "  approved (live traffic):   %d  %s" % (len(approved), ", ".join(p["id"] for p in approved)),
        "  not approved (refused):    %d" % len(refused),
        "  closed by the owner:       %d  %s" % (len(closed), ", ".join(p["id"] for p in closed)),
        "  offline fixtures:          %d" % len(fixtures),
        "  unverifiable from record:  %d  %s" % (len(unverifiable), ", ".join(p["id"] for p in unverifiable)),
        "",
        "%-28s %-13s %6s %8s %6s" % ("programme", "status", "record", "enabled", "not_en"),
    ]
    for p in doc["programs"]:
        rh = len(p.get("record_hosts") or [])
        en = len(p.get("in_scope") or [])
        ne = len(p.get("not_enabled_from_record") or [])
        lines.append("%-28s %-13s %6d %8d %6d" % (p["id"], p["status"], rh, en, ne))
    # Three states, printed as three: waiting on the owner, accepted by the owner, and removed. The list used to print
    # every exception under "waiting on the owner", so a decision taken that morning still read as an open question.
    buckets = {"pending": [], "accepted": [], "removed": []}
    for p in doc["programs"]:
        for e in (p.get("exceptions") or []):
            d = str(e.get("owner_decision") or "").strip().lower()
            key = "accepted" if d == "accepted" else ("removed" if d.startswith("removed") else "pending")
            buckets[key].append((p["id"], e["pattern"]))
    if buckets["pending"]:
        lines.append("")
        lines.append("exceptions - enabled by an approval, not named by its record, each waiting on the owner:")
        for prog_id, pattern in buckets["pending"]:
            lines.append("  %-24s %s" % (prog_id, pattern))
    if buckets["accepted"]:
        lines.append("")
        lines.append("exceptions the owner accepted - enabled although the record does not name them:")
        for prog_id, pattern in buckets["accepted"]:
            lines.append("  %-24s %s" % (prog_id, pattern))
    if buckets["removed"]:
        lines.append("")
        lines.append("exceptions removed - the pattern is no longer enabled:")
        for prog_id, pattern in buckets["removed"]:
            lines.append("  %-24s %s" % (prog_id, pattern))
    return "\n".join(lines)


def drift_against_committed(doc, path=None):
    path = path or authority_path()
    """What the committed authority says that the records no longer say, and what it never learned.

    Until 2026-12-12 08:35 `--check` compared enabled patterns with the records they claim to come from, and never
    compared the committed file with what this build produces. So six programmes could hold a frozen record - eternal,
    firo, lido-lend, reddit, soundcloud, zoho - and be named nowhere in the authority, which meant a lane holding a
    valid record for any of them was refused by the gate as out of scope. That is two scope systems in one estate, and
    this is the half that made it invisible.
    """
    try:
        committed = yaml.safe_load(open(path, encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return ["the committed authority cannot be read (%s), so nothing can be said about coverage" % exc]
    ref = str((committed.get("generated") or {}).get("records_ref") or "").strip()
    if not ref or ref.lower() == "unrecorded":
        out_ref = ["the committed authority cannot say which records state it came from (%s) - a rebuild names the "
                   "commit it was built from, and without it the file asserts a provenance it does not have"
                   % (ref or "no records_ref at all")]
    else:
        out_ref = []
    have = {p.get("id"): p for p in (committed.get("programs") or [])}
    want = {p.get("id"): p for p in (doc.get("programs") or [])}
    out = []
    out = list(out_ref)
    for slug in sorted(set(want) - set(have)):
        out.append("%s: the record is on disk and the authority does not name it (a stage holding that record is "
                   "refused as out of scope)" % slug)
    for slug in sorted(set(have) - set(want)):
        out.append("%s: the authority names it and no record is on disk" % slug)
    for slug in sorted(set(have) & set(want)):
        for field in ("in_scope", "excluded"):
            a = sorted(e.get("pattern") for e in (have[slug].get(field) or []))
            b = sorted(e.get("pattern") for e in (want[slug].get(field) or []))
            if a != b:
                out.append("%s: %s differs - committed %s, records %s" % (slug, field, a, b))
    return out


def widening_against(out_path, doc):
    """Every (programme, host) a write would make live that the file on disk does not have live.

    The drift check answers "does the authority match the records". It cannot answer "did this rebuild make
    something live that was not live a minute ago", because both questions are about the same new file. On
    2026-12-15 a rebuild took okx from 0 enabled patterns to 6 and bitwarden from 0 to 5 - inside a commit whose
    stated purpose was a third programme - and no check in the estate looked at the difference between the
    authority before the rebuild and after it. The eleven hosts were reverted by hand the same night.

    So a write compares itself with what it is about to overwrite, and a host that appears for the first time is
    a refusal rather than a line in a diff nobody reads. Narrowing is never refused: taking a host out of scope
    is the direction that cannot hurt anyone.
    """
    import yaml
    if not os.path.isfile(out_path):
        return []
    with open(out_path, encoding="utf-8") as fh:
        old = yaml.safe_load(fh) or {}
    before = {p.get("id"): {e.get("pattern") for e in (p.get("in_scope") or [])}
              for p in old.get("programs") or []}
    added = []
    for prog in doc.get("programs") or []:
        pid = prog.get("id")
        now = {e.get("pattern") for e in (prog.get("in_scope") or [])}
        for host in sorted(now - before.get(pid, set())):
            added.append((pid, host))
    return added


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", default=os.path.join(os.path.dirname(ROOT), "bounty-targets", "programmes"))
    ap.add_argument("--records-ref", default=None)
    ap.add_argument("--approvals", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--migrate", action="store_true", help="write approvals.yaml from the current authority")
    ap.add_argument("--check", action="store_true", help="do not write; exit 1 on drift")
    ap.add_argument("--third-state-baseline", default=None, metavar="PATH",
                    help="the dated list of record hosts that stay off; default docs/SCOPE-THIRD-STATE-BASELINE.json")
    ap.add_argument("--strict", action="store_true", help="with --check, also fail on an unverifiable record")
    ap.add_argument("--accept-widening", action="append", default=[], metavar="PROGRAMME",
                    help="name a programme whose new live hosts are a decision that was taken, not a side effect "
                         "of the rebuild; the write is refused for every programme not named here")
    args = ap.parse_args(argv)

    # `--approvals` has no default because the path lives with the scope data, not in this repository. Resolving it
    # here, through the one function that knows where that data is, means an unset BB_SCOPE_DATA produces the
    # sentence that names it instead of a TypeError from os.path.isfile(None). Found 2026-12-18 by the programmes
    # lane, whose gate runs this script and read the traceback as the gate's own verdict.
    if args.approvals is None:
        try:
            args.approvals = approvals_path()
        except scope_paths.ScopeDataMissing as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 2

    # The default output is the authority itself, and it was never filled in: widening_against() got None and
    # died with a TypeError, so a plain rebuild printed a traceback instead of either writing or refusing. Found
    # 2026-12-19 by the scope-records lane, which had been passing --out by hand and so never saw it.
    if args.out is None:
        args.out = authority_path()

    if args.migrate:
        migrate(authority_path(), args.approvals)
        print("wrote %s from %s" % (args.approvals, args.out or authority_path()))
        return 0

    if not os.path.isfile(args.approvals):
        print("error: %s not found (run --migrate once)" % args.approvals, file=sys.stderr)
        return 2
    if not os.path.isdir(args.records):
        print("error: records directory not found: %s" % args.records, file=sys.stderr)
        return 2

    doc, findings, records, third_states = build(args.approvals, args.records, args.records_ref)
    findings += third_state_findings(third_states, args.third_state_baseline)
    text = render(doc, findings, records)
    print(report(doc, records))
    if findings:
        print("\nfindings:")
        for f in findings:
            print("  - " + f)

    if args.check:
        unverifiable = [p["id"] for p in doc["programs"] if p.get("verification") == "unverifiable_from_record"]
        # An exception is pending only while nobody has decided it. `accepted` means the owner took it; a decision that
        # starts with `removed` means the pattern came off the enabled list - and both were being printed as "waiting on
        # the owner", which read as three open questions on doctolib that had been answered that morning.
        def _pending(e):
            d = str(e.get("owner_decision") or "").strip().lower()
            return d not in ("accepted",) and not d.startswith("removed")

        pending = [(p["id"], e["pattern"]) for p in doc["programs"]
                   for e in (p.get("exceptions") or []) if _pending(e)]
        drift = drift_against_committed(doc)
        if findings:
            print("\nFAIL: an enabled pattern contradicts the record it claims to come from.")
            return 1
        if drift:
            print("\nFAIL: the committed authority does not match the records it is built from (%d):" % len(drift))
            for d in drift:
                print("  - " + d)
            print("  rebuild: python3 scripts/scope_build.py --records <bounty-targets>/programmes "
                  "--records-ref \"$(git -C <bounty-targets> rev-parse --short HEAD)\"")
            return 1
        if args.strict and unverifiable:
            print("\nFAIL (strict): a record names no host, so its approval cannot be checked: %s"
                  % ", ".join(unverifiable))
            return 1
        if args.strict and pending:
            print("\nFAIL (strict): %d enabled pattern(s) wait on the owner's decision:" % len(pending))
            for prog_id, pattern in pending:
                print("  - %s: %s" % (prog_id, pattern))
            return 1
        print("\nCLEAN for drift: every enabled pattern is named by its record, or is an exception with a reason.")
        print("  exceptions carried: %d, pending the owner's decision: %d" % (
            sum(len(p.get("exceptions") or []) for p in doc["programs"]), len(pending)))
        if unverifiable:
            print("  unverifiable from record: %s" % ", ".join(unverifiable))
        return 0

    stateless = entries_without_status(args.approvals)
    if stateless:
        print("\nREFUSED: %d approval entr%s carry no status field: %s"
              % (len(stateless), "y" if len(stateless) == 1 else "ies", ", ".join(sorted(stateless))))
        print("  status is what a lane reads before it sends. An entry without one was being published as approved "
              "whenever `approved: true`, which is a default standing in for a value. Nothing was written.")
        return 1

    widened = widening_against(args.out, doc)
    accepted = set(args.accept_widening)
    blocked = [(pid, host) for pid, host in widened if pid not in accepted]
    if blocked:
        print("\nREFUSED: this rebuild would make %d host(s) live that the authority on disk does not have live:"
              % len(blocked))
        for pid, host in blocked:
            print("  - %s: %s" % (pid, host))
        print("  A rebuild may not widen scope as a side effect. If the owner approved these hosts, record the "
              "approval in approvals.yaml with a message id and name the programme here: "
              "--accept-widening <id> (once per programme). Nothing was written.")
        return 1
    if widened:
        print("\nwidening accepted on the command line for: %s"
              % ", ".join("%s (%d host(s))" % (pid, sum(1 for p, _ in widened if p == pid))
                          for pid in sorted(accepted & {p for p, _ in widened})))

    # D-35: an authority that cannot say which records state it came from is a file asserting a provenance it does
    # not have. The write is the moment the ref is known, so it is required here and nowhere earlier - a --check
    # legitimately runs without one, because it is reading a file that already names its own.
    if not str(args.records_ref or "").strip():
        print("\nREFUSED: no --records-ref, so the authority could not say which records state it came from. "
              "Nothing was written. Pass the commit the records were read at, e.g. "
              "--records-ref \"$(git -C <bounty-targets> rev-parse --short HEAD)\".")
        return 1

    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("\nwrote %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
