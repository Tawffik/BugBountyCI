#!/usr/bin/env python3
"""
pipeline/detection/access_control_engine.py

The first REAL engine built on the Detection Engine Framework
(pipeline/detection/engine.py). Everything before this commit was a toy
used only to validate the framework's interface.

Scope (V1 / Phase 1 only, per the project's own phased order — section
55/62): 401/403 candidates + safe path mutations + response comparison +
replay stability. Explicitly NOT in scope yet: method intelligence,
header intelligence, encoding tricks — those are Phase 2.

Where candidates come from: this engine does NOT re-probe the whole site
looking for protected endpoints. It reads endpoints smart-fuzzing's
response_diff.py already found returning 401/403
(<RD>/smart-fuzzing/response_diffs.json) and treats THAT recorded
response as the "Endpoint Blocked Baseline" (spec section 10.B / 14) —
reusing existing Response Intelligence output rather than duplicating
baseline logic in a new access_control/baseline.py, per the project's
explicit "don't duplicate baseline/response_diff" instruction.

Mutation set: a small, fixed, safe subset (spec section 20) — this is
deliberately NOT an open-ended fuzzer. Extending the mutation list is a
one-line change, not an architecture change.

Golden Rule enforcement: classify() never returns anything above LEAD
unless verify() has actually replayed the mutation and found it stable.
A single 403->200 observation is capped at LEAD, never HIGH_SIGNAL or
CONFIRMED, no matter how different the response looks.
"""
from __future__ import annotations

import json
import os
from typing import Callable, Optional
from pipeline.scope import in_scope_url, resolve_target_domain
from urllib.parse import urlsplit, urlunsplit

from pipeline.detection.engine import Candidate, DetectionEngine, Evidence

# Safe, fixed mutation set (spec section 20). Deliberately small — this
# is target-aware selection, not "generate hundreds of permutations".
PATH_MUTATIONS = [
    lambda p: p + "/",
    lambda p: p + "/.",
    lambda p: p + "/./",
    lambda p: p + "?x=1",
    lambda p: p + "?x=.js",  # Azure-style query extension (Notion Smart 403)
    lambda p: "//" + p.lstrip("/"),  # double-slash prefix, e.g. "//admin"
    lambda p: p + "%2f",
    lambda p: p + "%3f",
    lambda p: p + "..;/",
    lambda p: p + ";.js",
    lambda p: p + ".json",
]

BLOCKED_STATUSES = (401, 403)

# Cloudflare (and similar CDN/edge) infrastructure error codes: these
# mean the EDGE couldn't reach or negotiate with the origin server at
# all (SSL handshake failure, origin timeout, origin unreachable, ...).
# They are not a response from the application and must never be read
# as a "the access-control behavior changed" signal. Confirmed on a
# real run (a live programme): 3 of 4 candidates this engine classified
# HIGH_SIGNAL were actually status 525 (Cloudflare "SSL Handshake
# Failed") triggered by the mutation itself (a query string or
# double-slash apparently breaking the TLS/SNI negotiation at the edge)
# - a pure infrastructure artifact, not an access-control bypass.
EDGE_ERROR_STATUSES = set(range(520, 528))  # Cloudflare 520-527

# Redirects with empty/tiny bodies are not access-control success (audit #196
# Vimeo/.env → 308 empty was incorrectly elevatable via length delta alone).
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


# A Cloudflare challenge is an edge response, not an application one. Found on Doctolib (run 41235828335): seven
# HIGH_SIGNAL access-control entries on partners-staging.doctolib.fr were a 429 carrying the 134,564-byte challenge page
# against a 574-byte 401 baseline, with `cf-mitigated: challenge` on the response and the same body on a path that does
# not exist. Status and length both move when a challenge is served, so the differential test fires on every
# Cloudflare-fronted programme. The header is definitive; the size class is the fallback for a prober that does not
# keep headers, because the interstitial is ~130 KB where an application block page is hundreds of bytes.
CHALLENGE_HEADER = "cf-mitigated"
CHALLENGE_SIZE_CLASS = (60_000, 250_000)
CHALLENGE_MARKERS = ("just a moment", "__cf_chl", "cf-chl-", "checking your browser", "attention required")


def _is_edge_challenge(result: dict) -> bool:
    """True when this response is the CDN's own challenge, which is never a differential about the application."""
    headers = {}
    for k, v in (result.get("headers") or {}).items():
        headers[str(k).lower()] = str(v).lower()
    if "challenge" in headers.get(CHALLENGE_HEADER, ""):
        return True
    body = str(result.get("body") or "").lower()
    if body and any(m in body for m in CHALLENGE_MARKERS):
        return True
    length = int(result.get("length") or 0)
    if headers.get("server", "").startswith("cloudflare") and CHALLENGE_SIZE_CLASS[0] <= length <= CHALLENGE_SIZE_CLASS[1]:
        return True
    return False


def _is_empty_or_tiny_body(result: dict, threshold: int = 64) -> bool:
    return int(result.get("length") or 0) <= threshold


def _looks_generic_html(result: dict) -> bool:
    ct = (result.get("content_type") or "").lower()
    if "json" in ct or "xml" in ct or "text/plain" in ct:
        return False
    if "html" in ct or not ct:
        # Without body text we only have length/status — treat large HTML as generic
        # unless content-type is clearly structured data.
        return True
    return False


def _redirect_empty_noise(baseline: dict, result: dict) -> bool:
    st = result.get("status")
    if st not in REDIRECT_STATUSES:
        return False
    if not _is_empty_or_tiny_body(result):
        return False
    # 403 HTML → 308 empty is not disclosure / bypass evidence
    return True



def _mutate_url(url: str, mutator) -> Optional[str]:
    parts = urlsplit(url)
    if not parts.path:
        return None
    try:
        new_path = mutator(parts.path)
    except Exception:
        return None
    return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))


class AccessControlEngine(DetectionEngine):
    name = "access-control-v1"

    def __init__(self, results_dir: str, prober: Optional[Callable[[str], Optional[dict]]] = None,
                 max_endpoints: int = 30):
        self.results_dir = results_dir
        self.max_endpoints = max_endpoints
        # Injectable, same pattern as the toy engine: a real prober does
        # an actual HTTP GET with redirects disabled; tests substitute a
        # fake one so this engine is testable without any network access.
        self.prober = prober or self._no_network_prober

    def _no_network_prober(self, url: str) -> Optional[dict]:
        return None  # deliberately does nothing without an explicit prober — no accidental live traffic

    def prerequisites(self, target_profile: dict) -> bool:
        diffs = os.path.join(self.results_dir, "smart-fuzzing", "response_diffs.json")
        blocked = os.path.join(self.results_dir, "live", "blocked_surface.jsonl")
        return os.path.isfile(diffs) or (os.path.isfile(blocked) and os.path.getsize(blocked) > 0)

    def generate_candidates(self, target_profile: dict, vocabulary: dict) -> list[Candidate]:
        path = os.path.join(self.results_dir, "smart-fuzzing", "response_diffs.json")
        try:
            with open(path, "r", errors="ignore") as f:
                diffs = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            # Prerequisites only checked file presence; malformed must not
            # look like EMPTY_VALID (0 candidates after a successful run).
            raise RuntimeError(f"malformed response_diffs.json: {e}") from e
        if not isinstance(diffs, list):
            raise RuntimeError("response_diffs.json must be a JSON array")

        # DUPLICATE-classified hits are the same block page repeated —
        # skip them, one representative per (host, status, ~length)
        # cluster is enough; testing every near-identical duplicate would
        # violate the project's own "don't multiply the same signal"
        # rule that response_diff.py itself was fixed to enforce.
        blocked = [d for d in diffs
                   if d.get("status") in BLOCKED_STATUSES and d.get("classification") != "DUPLICATE"]
        blocked = blocked[: self.max_endpoints]

        candidates = []
        for hit in blocked:
            url = hit.get("url")
            if not url:
                continue
            baseline = {
                "status": hit.get("status"),
                "length": hit.get("length"),
                "content_type": hit.get("content_type"),
            }
            for mutator in PATH_MUTATIONS:
                mutated_url = _mutate_url(url, mutator)
                if not mutated_url or mutated_url == url:
                    continue
                candidates.append(Candidate(
                    target=mutated_url,
                    engine=self.name,
                    evidence_sources=["smart-fuzzing/response_diffs.json"],
                    metadata={"original_url": url, "baseline": baseline},
                ))
        # P0 Scope Firewall — never hand OOS URLs to prober
        target = resolve_target_domain(self.results_dir) or ""
        if not target:
            target = (os.environ.get("TARGET") or "").strip()
        if target:
            candidates = [
                c for c in candidates
                if in_scope_url(c.target, target) and in_scope_url(
                    (c.metadata or {}).get("original_url") or c.target, target
                )
            ]
        else:
            candidates = []  # fail closed: no TARGET → no active AC probes
        return candidates

    def detect(self, candidate: Candidate) -> Optional[Evidence]:
        result = self.prober(candidate.target)
        if result is None:
            return None  # prober couldn't reach it — no signal, not a failure worth reporting

        if _is_edge_challenge(result):
            return Evidence(candidate=candidate, classification="NOISE",
                             reason=(f"status {result.get('status')} with the CDN's own challenge "
                                     f"({result.get('length')} bytes, cf-mitigated={((result.get('headers') or {}).get('cf-mitigated') or 'absent')}) "
                                     "is an edge response, not an access-control differential — the status and the "
                                     "length both change when a challenge is served, so this is not a signal"),
                             details={"mutation_response": result})

        if result.get("status") in EDGE_ERROR_STATUSES:
            return Evidence(candidate=candidate, classification="NOISE",
                             reason=f"status {result.get('status')} is a CDN/edge infrastructure error "
                                    f"(e.g. Cloudflare 52x), not an application response — the mutation "
                                    f"itself likely broke the request at the edge, this is not a signal",
                             details={"mutation_response": result})

        baseline = candidate.metadata.get("baseline", {})
        if _redirect_empty_noise(baseline, result):
            return Evidence(
                candidate=candidate,
                classification="NOISE",
                reason=(
                    f"status {result.get('status')} with empty/tiny body is a redirect, "
                    "not unauthorized resource access or file disclosure"
                ),
                details={"mutation_response": result},
            )

        # 404 / 429 alone after mutation are not access-control success
        if result.get("status") in (404, 429, 410):
            return Evidence(
                candidate=candidate,
                classification="NOISE",
                reason=f"status {result.get('status')} after mutation is not an access-control bypass signal",
                details={"mutation_response": result},
            )

        reasons = []
        changed = False

        if result.get("status") != baseline.get("status"):
            reasons.append(f"status {result.get('status')} != blocked-baseline {baseline.get('status')}")
            changed = True

        base_len = max(baseline.get("length") or 0, 1)
        length_diff = abs((result.get("length") or 0) - base_len)
        if length_diff >= max(base_len * 0.15, 200):
            reasons.append(f"length differs by {length_diff} bytes from blocked-baseline")
            changed = True

        base_ct = (baseline.get("content_type") or "").split(";")[0].strip()
        hit_ct = (result.get("content_type") or "").split(";")[0].strip()
        if base_ct and hit_ct and base_ct != hit_ct:
            reasons.append(f"content-type {hit_ct} != blocked-baseline {base_ct}")
            changed = True

        if not changed:
            return Evidence(candidate=candidate, classification="NOISE",
                             reason="mutation response matches the original blocked response",
                             details={"mutation_response": result})

        # Two rejections are not a bypass. On run 49923903214 the engine called a 400 against a 403 a LEAD, because
        # the status changed and the length changed with it - both differences between two refusals. A refusal that
        # becomes a different refusal is still a refusal, so the mutation has to answer something other than a 4xx/5xx
        # for the change to mean anything about access.
        try:
            both_rejections = int(baseline.get("status") or 0) >= 400 and int(result.get("status") or 0) >= 400
        except (TypeError, ValueError):
            both_rejections = False
        if both_rejections:
            return Evidence(candidate=candidate, classification="NOISE",
                             reason=(f"status {result.get('status')} against a blocked baseline of "
                                     f"{baseline.get('status')} is a rejection compared with a rejection - the "
                                     "difference is between two refusals, not an access-control bypass"),
                             details={"mutation_response": result})

        # A single observed change is a LEAD at most — see module docstring.
        # verify() is what can promote this further, and only with replay evidence.
        return Evidence(candidate=candidate, classification="LEAD",
                         reason="; ".join(reasons), details={"mutation_response": result})

    def verify(self, evidence: Evidence) -> Evidence:
        if evidence.classification != "LEAD":
            return evidence  # NOISE stays NOISE; nothing to verify

        replay_results = [self.prober(evidence.candidate.target) for _ in range(2)]
        if any(r is None for r in replay_results):
            evidence.stable = None
            evidence.reason += "; replay incomplete (prober returned nothing) — confidence not raised"
            return evidence

        statuses = {r.get("status") for r in replay_results}
        lengths = {r.get("length") for r in replay_results}
        stable = len(statuses) == 1 and len(lengths) == 1
        evidence.stable = stable

        if not stable:
            evidence.reason += "; unstable across replay — NOT promoted, confidence lowered"
            return evidence  # stays LEAD, not upgraded

        if any(_is_edge_challenge(r) for r in replay_results):
            evidence.classification = "NOISE"
            evidence.reason += "; the replays are the CDN's challenge page, not the application — NOISE"
            return evidence

        baseline = evidence.candidate.metadata.get("baseline", {})
        hit = replay_results[0] or {}
        base_len = max(baseline.get("length") or 0, 1)
        result_len = hit.get("length") or 0
        st = hit.get("status")

        # Never elevate redirects, rate-limits, or empty bodies to HIGH_SIGNAL
        if st in REDIRECT_STATUSES or _is_empty_or_tiny_body(hit):
            evidence.reason += (
                f"; stable status={st} empty/redirect — remains LEAD at most "
                "(not HIGH_SIGNAL; no resource body)"
            )
            # Downgrade pure redirect-empty to NOISE if we only saw redirect
            if st in REDIRECT_STATUSES and _is_empty_or_tiny_body(hit):
                evidence.classification = "NOISE"
                evidence.reason += "; demoted to NOISE (empty redirect is not AC success)"
            return evidence
        if st in (404, 429, 410) or st in EDGE_ERROR_STATUSES:
            evidence.classification = "NOISE"
            evidence.reason += f"; stable status={st} is not unauthorized access — NOISE"
            return evidence

        endpoint_specific = abs(result_len - base_len) >= max(base_len * 0.5, 1000)
        # Large generic HTML (SPA/CDN) is not HIGH_SIGNAL without structured content type
        if endpoint_specific and _looks_generic_html(hit) and st == 200:
            evidence.reason += (
                "; stable large HTML/unknown type — remains LEAD "
                "(need structured/sensitive content for HIGH_SIGNAL)"
            )
            return evidence

        if stable and endpoint_specific and st is not None and 200 <= int(st) < 300:
            evidence.classification = "HIGH_SIGNAL"
            evidence.reason += "; stable across 2 replays with substantial endpoint-specific content — HIGH_SIGNAL"
        else:
            evidence.reason += "; stable but not substantially endpoint-specific — remains LEAD"
        return evidence
