import json
from urllib.parse import urlparse, urlunparse
#!/usr/bin/env python3
"""
pipeline/detection/hunter_queue_builder.py

The last piece of V1: instead of the researcher opening 3-4 separate
files (detection/hunter_queue_preview.txt, ai_agent/idor_findings.txt,
smart-fuzzing/interesting.txt) and cross-referencing them by hand, this
merges everything into one prioritized hunter_queue.md.

Priority order (highest first) — NOT vulnerability severity, this is
investigation priority per the project's own Signal Ranking rule:
  1. HIGH_SIGNAL / CONFIRMED  (from Access-Control / Open Redirect —
     stable, replay-verified)
  2. IDOR-CANDIDATE            (from the Phase 5 IDOR step — already its
     own distinct evidence class, kept separate from LEAD since it has
     its own methodology and disclaimer)
  3. LEAD                      (single-observation, not yet replay-
     verified, or replay was inconclusive)
  4. INTERESTING                (from smart-fuzzing/interesting.txt —
     weakest tier: a response-diff signal with no replay/verification
     step at all, the earliest and least-verified stage of the pipeline)

Every entry keeps the Golden Rule wording from its own source ("a
changed response is a signal, not a vulnerability" / IDOR's own
enumeration-not-confirmed disclaimer) — this file does not simplify or
strip those caveats away when merging.
"""
import argparse
import json
import os

try:
    from classify_info_disclosure_body import classify_fixed_path_body
except ImportError:
    try:
        import importlib.util
        _cp = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "scripts", "classify_info_disclosure_body.py")
        _spec = importlib.util.spec_from_file_location("classify_info_disclosure_body", _cp)
        _mod = importlib.util.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        classify_fixed_path_body = _mod.classify_fixed_path_body
    except Exception:
        classify_fixed_path_body = None
import re

# The one tier ladder, as data: config/signal_tiers.json. This repository holds the canonical copy;
# zero-track-harness vendors it byte-identically and pins the sha256 of these bytes, so the two trees
# cannot drift without one of them failing a test. It lives in config/ rather than in this file because
# a ladder written twice drifts silently: RESEARCH_CONTEXT ranked 5 here and 4 in the other tree, and
# nothing in either tree noticed.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TIERS_PATH = os.path.join(REPO_ROOT, "config", "signal_tiers.json")


def _load_priority_order(path: str = TIERS_PATH) -> dict:
    """Read the ladder. Refuse rather than guess: a queue built on an absent ladder sorts by nothing."""
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        raise SystemExit(
            "config/signal_tiers.json cannot be read (%s); refusing to rank leads on a ladder I do not have" % exc)
    except ValueError as exc:
        raise SystemExit(
            "config/signal_tiers.json is not valid JSON (%s); refusing to rank leads on it" % exc)
    rank = doc.get("rank")
    if not isinstance(rank, dict) or not rank:
        raise SystemExit("config/signal_tiers.json has no rank map; refusing to rank leads on it")
    return {str(k): int(v) for k, v in rank.items()}


PRIORITY_ORDER = _load_priority_order()
# Within same priority_class, prefer research-dense engines over low-value noise.
ENGINE_TIER = {
    "ssrf-v1": 8,  # demote differential SSRF below disclosure-style engines
    "access-control": 0,
    "open-redirect": 0,
    "linkfinder_api": 1,
    "smart-fuzzing/response_diff": 2,
    "representation_differential": 2,
    "historical_pivot": 4,
    "relationship_cross_engine": 5,
}




def normalize_entry(entry: dict) -> dict:
    """Ensure every queue row has priority_class/engine/target for sort+render."""
    if not isinstance(entry, dict):
        return {"priority_class": "RESEARCH_CONTEXT", "engine": "unknown", "target": "?", "reason": str(entry), "stable": None}
    e = dict(entry)
    cls = e.get("priority_class") or e.get("classification") or "RESEARCH_CONTEXT"
    if cls not in PRIORITY_ORDER:
        cls = "RESEARCH_CONTEXT"
    e["priority_class"] = cls
    e["classification"] = e.get("classification") or cls
    e["engine"] = e.get("engine") or e.get("source") or "unknown"
    e["target"] = e.get("target") or "?"
    e["reason"] = e.get("reason") or ""
    if "stable" not in e:
        e["stable"] = None
    return e

def demote_unconfirmed_ssrf(entry: dict) -> dict:
    """SSRF HIGH_SIGNAL without OOB_CONFIRMED → LEAD for queue ranking."""
    eng = (entry.get("engine") or entry.get("source") or "").lower()
    cls = entry.get("classification") or entry.get("priority_class") or ""
    reason = entry.get("reason") or entry.get("detail") or ""
    if "ssrf" in eng and cls == "HIGH_SIGNAL":
        if "OOB_CONFIRMED" not in reason and not entry.get("oob_confirmed"):
            entry = dict(entry)
            entry["classification"] = "LEAD"
            entry["priority_class"] = "LEAD"
            entry["classification_note"] = "demoted_ssrf_high_signal_without_oob"
            entry["reason"] = (reason + "; kept LEAD (no OOB callback verified)").strip("; ")
    return entry

def _load_oob_confirmed_labels(results_dir):
    """Labels that OOB Check actually observed (not merely probed)."""
    confirmed = set()
    path = os.path.join(results_dir, "ai_agent", "oob_findings.txt")
    if not os.path.isfile(path):
        return confirmed
    try:
        with open(path, "r", errors="ignore") as f:
            text = f.read()
    except OSError:
        return confirmed
    for m in re.findall(r"\b([a-f0-9]{12})\b", text, re.I):
        confirmed.add(m.lower())
    return confirmed


def _annotate_oob_status(reason, details, confirmed_labels):
    """Clarify OOB probe vs confirmed using oob_findings.txt."""
    details = details or {}
    label = str(details.get("oob_label") or "").lower()
    if not label:
        return reason
    if label in confirmed_labels:
        if "OOB_CONFIRMED" not in reason:
            reason = reason + f"; OOB_CONFIRMED label={label}"
        return reason
    reason = reason.replace(
        "OOB callback registered",
        "OOB probe fired (not confirmed)",
    )
    if "OOB_NOT_SEEN" not in reason:
        reason = reason + f"; OOB_NOT_SEEN (label={label}) — OOB callback not observed; LEAD only"
    return reason




def _target_host_path_key(target: str) -> str:
    """Identity for scheme-pair dedupe: host + path (+ query template), ignore scheme."""
    raw = (target or "").strip()
    if not raw or raw == "?":
        return raw
    try:
        u = urlparse(raw if "://" in raw else "http://" + raw)
        host = (u.hostname or "").lower()
        path = u.path or "/"
        q = u.query or ""
        # The fragment carries the operation on a GraphQL endpoint: #getPastes and
        # #CreatePaste are different operations on the same host|path|query, and
        # dropping it collapsed them into one row before ranking began. Normalised
        # the same way the path is (lowercase, no trailing slash) so #getPastes and
        # #GetPastes do not become two rows by accident.
        frag = (u.fragment or "").lower().rstrip("/")
        return f"{host}|{path}|{q}|{frag}"
    except Exception:
        return raw.lower()


def dedupe_scheme_pairs(entries: list) -> list:
    """If two HIGH_SIGNAL/LEAD rows differ only by http vs https, keep one (prefer https).

    Evidence: capital.com #139 produced duplicate SSRF HIGH_SIGNAL for http:// and https://
    with the same differential evidence — doubles analyst load without new signal.
    """
    prefer_cls = {"HIGH_SIGNAL", "LEAD", "CONFIRMED", "IDOR-CANDIDATE"}
    best = {}  # (engine, cls, key) -> entry
    order = []
    for e in entries:
        cls = e.get("priority_class") or ""
        if cls not in prefer_cls:
            order.append(("keep", e))
            continue
        key = (e.get("engine"), cls, _target_host_path_key(e.get("target") or ""))
        prev = best.get(key)
        tgt = e.get("target") or ""
        if prev is None:
            best[key] = e
            order.append(("keyed", key))
            continue
        # prefer https
        prev_t = prev.get("target") or ""
        if tgt.startswith("https://") and not prev_t.startswith("https://"):
            best[key] = e
    out = []
    seen = set()
    for kind, val in order:
        if kind == "keep":
            out.append(val)
        else:
            if val in seen:
                continue
            seen.add(val)
            out.append(best[val])
    return out




def load_cloud_exposure_findings(results_dir, limit=25):
    """Cloud exposure LEADs only — never CONFIRMED (Notion Cloud Exposure gates)."""
    path = os.path.join(results_dir, "detection", "cloud_exposure_findings.jsonl")
    out = []
    if not os.path.isfile(path):
        return out
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                disp = row.get("final_disposition") or ""
                if disp not in ("exposure_lead", "content_supported", "provider_clue"):
                    continue
                if disp == "provider_clue" and (row.get("probe") or {}).get("response_class") not in (
                    "listing_evidence", "content_200", "access_denied",
                ):
                    continue
                cls = "LEAD" if disp in ("exposure_lead", "content_supported") else "INTERESTING"
                reason = (
                    f"cloud_exposure {row.get('provider_hypothesis')} "
                    f"disp={disp} scope={row.get('scope_disposition')} "
                    f"never_auto_confirmed"
                )
                out.append({
                    "target": row.get("asset_normalized") or row.get("host"),
                    "engine": "cloud_exposure",
                    "priority_class": cls,
                    "classification": cls,
                    "reason": reason,
                    "stable": None,
                    "source": "cloud_exposure",
                    "evidence": {
                        "provider": row.get("provider_hypothesis"),
                        "disposition": disp,
                        "probe": row.get("probe"),
                        "sources": row.get("source_artifact_refs"),
                    },
                })
                if len(out) >= limit:
                    break
    except OSError:
        pass
    return out


def load_smart_403_findings(results_dir, limit=25):
    """LEAD-only Smart 403 differentials from Notion framework phase — never CONFIRMED."""
    path = os.path.join(results_dir, "detection", "smart_403_findings.jsonl")
    if not os.path.isfile(path):
        return []
    entries = []
    try:
        with open(path, "r", errors="ignore") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if row.get("classification") not in ("LEAD", "HIGH_SIGNAL"):
                    continue
                entries.append({
                    "priority_class": "LEAD",
                    "classification": "LEAD",
                    "engine": "smart-403",
                    "target": row.get("request_url") or row.get("target") or "?",
                    "reason": (
                        f"smart_403 {row.get('technique')} tech={row.get('tech_profile')} "
                        f"{row.get('reason')}; LEAD only — human replay required"
                    ),
                    "stable": None,
                })
                if len(entries) >= limit:
                    break
    except OSError:
        return []
    return entries

def load_detection_evidence(results_dir):
    """From detection/engine_results.json — Access-Control + Open Redirect
    (and any future engine that plugs into the same framework)."""
    path = os.path.join(results_dir, "detection", "engine_results.json")
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", errors="ignore") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"⚠️ hunter: malformed detection/engine_results.json ({e}) — treating as no detection evidence")
        return []
    if isinstance(data, dict) and "engine" in data:
        data = [data]
    if not isinstance(data, list):
        print("⚠️ hunter: engine_results.json unexpected type — treating as no detection evidence")
        return []

    confirmed_labels = _load_oob_confirmed_labels(results_dir)
    entries = []
    for engine_result in data:
        engine_name = engine_result.get("engine", "unknown-engine")
        for ev in engine_result.get("evidence", []):
            cls = ev.get("classification")
            if cls not in ("LEAD", "HIGH_SIGNAL", "CONFIRMED"):
                continue  # NOISE/UNKNOWN/DUPLICATE never reach the hunter queue
            reason = _annotate_oob_status(
                ev.get("reason", "") or "",
                ev.get("details") or {},
                confirmed_labels,
            )
            entry = {
                "priority_class": cls,
                "classification": cls,
                "engine": engine_name,
                "target": ev.get("candidate", {}).get("target", "?"),
                "reason": reason,
                "stable": ev.get("stable"),
                "oob_confirmed": "OOB_CONFIRMED" in reason,
            }
            entry = demote_unconfirmed_ssrf(entry)
            entry["priority_class"] = entry.get("classification") or entry["priority_class"]
            # CONFIRMED is never auto-emitted for SSRF differential
            if "ssrf" in engine_name.lower() and entry["priority_class"] == "CONFIRMED":
                entry["priority_class"] = "LEAD"
                entry["classification"] = "LEAD"
            entries.append(entry)
    return entries


def load_idor_findings(results_dir):
    """From ai_agent/idor_findings.txt — the Phase 5 IDOR step's own
    line-based output. Format: '[IDOR-CANDIDATE] <url> | Status:.. | ...'
    parsed loosely since this predates the structured Evidence schema."""
    path = os.path.join(results_dir, "ai_agent", "idor_findings.txt")
    if not os.path.isfile(path):
        return []
    with open(path, "r", errors="ignore") as f:
        lines = [l.strip() for l in f if l.strip()]

    entries = []
    for line in lines:
        if not line.startswith("[IDOR-CANDIDATE]") and not line.startswith("[IDOR"):
            continue  # skip "No IDOR findings" placeholder line, or anything unexpected
        m = re.match(r"\[([\w-]+)\]\s*(\S+)\s*\|(.*)", line)
        if not m:
            continue
        entries.append({
            "priority_class": "IDOR-CANDIDATE",
            "engine": "idor-phase5",
            "target": m.group(2),
            "reason": m.group(3).strip(),
            "stable": None,
        })
    return entries


def load_smart_fuzzing_interesting(results_dir):
    """From smart-fuzzing/interesting.txt — response_diff.py's output.
    This is the weakest tier: no replay/verification step exists for it
    at all, unlike the detection engines above."""
    path = os.path.join(results_dir, "smart-fuzzing", "interesting.txt")
    if not os.path.isfile(path):
        return []
    with open(path, "r", errors="ignore") as f:
        content = f.read()

    entries = []
    # interesting.txt's own format: "<url> [<status>] <length> bytes\n  <reason>\n\n"
    blocks = [b.strip() for b in content.split("\n\n") if b.strip() and not b.startswith("#")]
    for block in blocks:
        lines = block.splitlines()
        if not lines:
            continue
        target = lines[0].strip()
        reason = lines[1].strip() if len(lines) > 1 else ""
        entries.append({
            "priority_class": "INTERESTING",
            "engine": "smart-fuzzing/response_diff",
            "target": target,
            "reason": reason,
            "stable": None,
        })
    return entries




def load_linkfinder_api_routes(results_dir, limit=25):
    """API_ROUTE rows from LinkFinder normalize → INTERESTING hunter seeds.

    Does NOT claim vulnerabilities. Surfaces JS-discovered API paths that
    would otherwise only live in js_deep/ and relationships (capital.com #133
    had 32 API routes with zero Hunter visibility beyond SSRF/historical).
    """
    path = os.path.join(results_dir, "js_deep", "linkfinder_normalized.jsonl")
    if not os.path.isfile(path):
        return []
    entries = []
    seen = set()
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if len(entries) >= limit:
                break
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("classification") != "API_ROUTE":
                continue
            ep = (rec.get("resolved_url") or rec.get("raw_value") or "").strip().rstrip("\\")
            if not ep or ep in seen:
                continue
            # skip obvious static leftovers
            if ep.lower().endswith((".js", ".css", ".map", ".mjs")):
                continue
            seen.add(ep)
            src = rec.get("source_js") or "linkfinder"
            entries.append({
                "priority_class": "INTERESTING",
                "engine": "linkfinder_api",
                "target": ep,
                "reason": (
                    f"JS-discovered API_ROUTE (source={src[:80]}). "
                    f"Surface candidate for auth/object/parameter analysis — not a vulnerability."
                ),
                "stable": None,
            })
    return entries


def _is_scheme_only_redirect(validation_url: str, location: str) -> bool:
    """True when redirect only upgrades http↔https (or :443) on same host+path.

    capital.com #134: all 40 REDIRECTED hunter entries were scheme-only 301s.
    Those remain valid evidence in historical_validations.jsonl but are low
    value as Hunter INTERESTING items relative to API/SSRF candidates.
    """
    if not validation_url or not location:
        return False
    try:
        a, b = urlparse(validation_url), urlparse(location)
    except Exception:
        return False
    host_a = (a.hostname or "").lower()
    host_b = (b.hostname or "").lower()
    if not host_a or host_a != host_b:
        return False
    path_a = (a.path or "/").rstrip("/") or "/"
    path_b = (b.path or "/").rstrip("/") or "/"
    if path_a != path_b:
        return False
    # same host+path; different scheme (or explicit :443 on https netloc) counts as scheme-only
    if a.scheme != b.scheme:
        return True
    return False

def load_historical_validations(results_dir):
    """Bounded historical path validation outcomes → hunter seeds.

    Only CURRENTLY_REACHABLE and REDIRECTED become INTERSTING/LEAD-style work
    items. CURRENTLY_UNREACHABLE / NOT_RUN / ERROR stay as evidence in
    historical_validations.jsonl and are NOT zero-finding claims.
    HISTORICAL_PATH_CURRENT_HOST is a candidate, not a dead endpoint.
    """
    path = os.path.join(results_dir, "info_disclosure", "historical_validations.jsonl")
    if not os.path.isfile(path):
        return []
    entries = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            outcome = row.get("outcome") or ""
            if outcome not in ("CURRENTLY_REACHABLE", "REDIRECTED"):
                continue
            vurl = row.get("validation_url") or row.get("historical_url") or ""
            if not vurl:
                continue
            status = row.get("status")
            loc = row.get("location") or ""
            # Keep scheme-only redirects out of Hunter (still in validations artifact)
            if outcome == "REDIRECTED" and _is_scheme_only_redirect(vurl, loc):
                continue
            reason = (
                f"historical path validated current {outcome}"
                f" (status={status}"
                + (f", location={loc[:80]}" if loc else "")
                + "). Evidence only — not a vulnerability. "
                f"source={row.get('historical_source') or 'archive'}; "
                f"ladder={row.get('evidence_ladder')}; "
                f"next={row.get('next_pivot')}"
            )
            entries.append({
                "priority_class": "INTERESTING",
                "engine": "historical_pivot",
                "target": f"{vurl} [{status}] ({outcome})",
                "reason": reason[:500],
                "stable": None,
            })
    return entries



def load_representation_diffs(results_dir):
    """MEANINGFUL representation differentials only → Hunter INTERESTING."""
    path = os.path.join(results_dir, "info_disclosure", "representation_diffs.jsonl")
    if not os.path.isfile(path):
        return []
    entries = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if row.get("outcome") != "MEANINGFUL_DIFFERENTIAL":
                continue
            url = row.get("url") or ""
            diff = row.get("differential") or {}
            signals = "; ".join(diff.get("signals") or [])[:200]
            sens = ",".join(diff.get("sensitive_keys") or [])[:80]
            reason = (
                f"representation differential (Accept html vs json). {signals}. "
                + (f"sensitive_keys_hint={sens}. " if sens else "")
                + "Evidence only — not a vulnerability. "
                f"ladder={row.get('evidence_ladder')}; next={row.get('next_pivot')}"
            )
            entries.append({
                "priority_class": "INTERESTING",
                "engine": "representation_differential",
                "target": url[:250],
                "reason": reason[:500],
                "stable": None,
            })
    return entries




def _currently_reachable_historical_paths(results_dir):
    """Paths with CURRENTLY_REACHABLE historical validation (host-agnostic path key)."""
    path = os.path.join(results_dir, "info_disclosure", "historical_validations.jsonl")
    out = set()
    if not os.path.isfile(path):
        return out
    try:
        with open(path, "r", errors="ignore") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                if row.get("outcome") != "CURRENTLY_REACHABLE":
                    continue
                p = (row.get("historical_path") or "").strip().lower()
                if p:
                    out.add(p)
                vurl = row.get("validation_url") or ""
                if vurl:
                    try:
                        pp = urlparse(vurl).path or ""
                        if pp:
                            out.add(pp.lower().rstrip("/") or pp.lower())
                    except Exception:
                        pass
    except Exception:
        return out
    return out


def load_cross_engine_relationships(results_dir, limit=40, exclude_targets=None):
    """Surface cross-engine relationships as research context — not findings.

    Prefer HISTORICAL_PATH_AND_JS_API over JS_API_AND_LIVE_ENDPOINT.
    Does NOT load SECRET_CANDIDATE edges (SI Hunter promotion remains off).
    Drops targets already present in higher-priority queue entries when exclude_targets given.
    """
    path = os.path.join(results_dir, "meta", "relationships.jsonl")
    if not os.path.isfile(path):
        return []
    exclude = set(exclude_targets or [])
    reachable_hist = _currently_reachable_historical_paths(results_dir)
    hist, live = [], []
    try:
        with open(path, "r", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                rtype = row.get("type") or ""
                if rtype not in ("HISTORICAL_PATH_AND_JS_API", "JS_API_AND_LIVE_ENDPOINT"):
                    continue
                if rtype == "HISTORICAL_PATH_AND_JS_API":
                    path_label = (row.get("from") or "").replace("historical_path:", "")
                else:
                    path_label = (row.get("from") or "").replace("js_path:", "") or (row.get("to") or "").replace("endpoint:", "")
                if not path_label or path_label in exclude:
                    continue
                prio = "RESEARCH_CONTEXT"
                extra = ""
                # Corroborate HISTORICAL∩JS with CURRENTLY_REACHABLE validation when available
                norm = path_label.strip().lower().rstrip("/") or path_label.strip().lower()
                if rtype == "HISTORICAL_PATH_AND_JS_API" and (
                    path_label.strip().lower() in reachable_hist or norm in reachable_hist
                ):
                    prio = "INTERESTING"
                    extra = (
                        "Corroborated: historical validation outcome CURRENTLY_REACHABLE "
                        "for this path. Still not a vulnerability — prioritize manual review. "
                    )
                entry = {
                    "target": path_label[:200],
                    "engine": "relationship_cross_engine",
                    "priority_class": prio,
                    "reason": (
                        (
                            "Cross-engine relationship: historical archive path also appears "
                            "in JS/LinkFinder routes. "
                            if rtype == "HISTORICAL_PATH_AND_JS_API"
                            else "Cross-engine relationship: JS/LinkFinder route also appears "
                            "in the modeled endpoint surface. "
                        )
                        + extra
                        + "Not a vulnerability — research context only. "
                        f"engines={row.get('engines')}; provenance={row.get('provenance')}. "
                        "Suggested next: compare current behaviour for this path "
                        "within authorized scope."
                    ),
                    "stable": None,
                    "details": {
                        "relationship_type": rtype,
                        "from": row.get("from"),
                        "to": row.get("to"),
                        "provenance": row.get("provenance"),
                        "corroborated_reachable": prio == "INTERESTING",
                    },
                }
                if rtype == "HISTORICAL_PATH_AND_JS_API":
                    hist.append(entry)
                else:
                    live.append(entry)
    except Exception:
        return []
    # Prefer historical; dedupe by target within this layer
    seen, out = set(), []
    for e in hist + live:
        t = e["target"]
        if t in seen:
            continue
        seen.add(t)
        out.append(e)
        if len(out) >= limit:
            break
    return out



def load_id_like_parameters(results_dir, limit=15):
    """Surface id-like parameter names as RESEARCH_CONTEXT — not IDOR findings."""
    path = os.path.join(results_dir, "detection", "parameter_intelligence.json")
    if not os.path.isfile(path):
        return []
    try:
        with open(path, "r", errors="ignore") as f:
            pi = json.load(f)
    except Exception:
        return []
    id_re = re.compile(
        r"(?:^|[_-])(id|user_?id|account_?id|uid|uuid|order_?id|org_?id|customer_?id)(?:$|[_-])",
        re.I,
    )
    out, seen = [], set()
    for ep in (pi.get("endpoints") or []):
        if len(out) >= limit:
            break
        path_s = (ep.get("endpoint") or "")[:200]
        params = ep.get("parameters") or ep.get("params") or []
        for pname in params:
            name = pname if isinstance(pname, str) else (pname.get("name") if isinstance(pname, dict) else "")
            if not name or not id_re.search(str(name)):
                continue
            key = (path_s, str(name).lower())
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "target": f"{path_s}?{name}=",
                "engine": "parameter_intelligence",
                "priority_class": "RESEARCH_CONTEXT",
                "reason": (
                    f"Id-like parameter name observed on surface: {name}. "
                    "Not an IDOR finding — research context for authorized object/auth testing."
                ),
                "stable": None,
                "details": {"endpoint": path_s, "param": name},
            })
            break
    return out



def _id_like_param_index(results_dir):
    """endpoint path/url -> list of id-like param names from parameter_intelligence."""
    path = os.path.join(results_dir, "detection", "parameter_intelligence.json")
    out = {}
    if not os.path.isfile(path):
        return out
    try:
        with open(path, "r", errors="ignore") as f:
            pi = json.load(f)
    except Exception:
        return out
    id_re = re.compile(
        r"(?:^|[_-])(id|user_?id|account_?id|uid|uuid|order_?id|org_?id|customer_?id)(?:$|[_-])",
        re.I,
    )
    for ep in (pi.get("endpoints") or []):
        path_s = (ep.get("endpoint") or "").strip()
        if not path_s:
            continue
        names = []
        for pname in (ep.get("parameters") or ep.get("params") or []):
            name = pname if isinstance(pname, str) else (pname.get("name") if isinstance(pname, dict) else "")
            if name and id_re.search(str(name)):
                names.append(str(name))
        if names:
            out[path_s] = names
            try:
                p = urlparse(path_s if "://" in path_s else "http://x" + path_s)
                if p.path:
                    out[p.path] = names
            except Exception:
                pass
    return out


def annotate_leads_with_object_params(entries, results_dir):
    """G-depth-api light: note id-like params on same path as AC/SSRF LEADs.

    Does not upgrade classification to CONFIRMED. Adds research context only.
    """
    idx = _id_like_param_index(results_dir)
    if not idx:
        return entries
    for e in entries:
        cls = e.get("priority_class") or ""
        if cls not in ("LEAD", "HIGH_SIGNAL", "INTERESTING"):
            continue
        tgt = e.get("target") or ""
        matched = None
        for key, names in idx.items():
            if key and key in tgt:
                matched = names
                break
        if not matched:
            try:
                path = urlparse(tgt.split()[0] if tgt else "").path or ""
                matched = idx.get(path)
            except Exception:
                matched = None
        if matched:
            note = (
                f" Object-param surface also lists id-like name(s): {', '.join(matched[:5])}."
                " Not proof of IDOR — authorized object/auth testing context only."
            )
            e["reason"] = ((e.get("reason") or "") + note)[:500]
            det = e.get("details") if isinstance(e.get("details"), dict) else {}
            det = dict(det or {})
            det["id_like_params"] = matched[:5]
            e["details"] = det
    return entries



def load_fixed_path_info_disclosure(results_dir, limit=20):
    """Fixed-path info disclosure → Hunter seeds with body-aware disposition.

    - CONTENT_SUPPORTED → INTERESTING (still not confirmed vulnerability)
    - PATH_LEAD (no body) → INTERESTING with low-confidence caveat
    - SPA/WAF/AUTH/PLACEHOLDER/NOISE → skipped (not INTERESTING)
    - INCONCLUSIVE/MALFORMED → RESEARCH_CONTEXT
    Never CONFIRMED.
    """
    mapping = (
        ("git_exposure.txt", "info_disclosure_git"),
        ("backup_files.txt", "info_disclosure_backup"),
        ("config_files.txt", "info_disclosure_config"),
    )
    # Load optional probe bodies (index by exact URL + scheme-swapped URL + path)
    probe = {}
    pp = os.path.join(results_dir, "info_disclosure", "probe_results.jsonl")
    if os.path.isfile(pp):
        try:
            with open(pp, "r", errors="ignore") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        row = json.loads(line)
                    except Exception:
                        continue
                    u = (row.get("url") or "").strip()
                    if not u:
                        continue
                    probe[u] = row
                    try:
                        pr = urlparse(u)
                        if pr.scheme in ("http", "https"):
                            alt = urlunparse(
                                ("https" if pr.scheme == "http" else "http",)
                                + pr[1:]
                            )
                            probe.setdefault(alt, row)
                        path_key = (pr.path or "").rstrip("/") or "/"
                        host = (pr.hostname or "").lower()
                        if host and path_key:
                            port = pr.port
                            if port and port not in (80, 443):
                                probe.setdefault(f"{host}:{port}|{path_key}", row)
                            probe.setdefault(f"{host}|{path_key}", row)
                    except Exception:
                        pass
        except Exception:
            pass

    out = []
    for fname, engine in mapping:
        path = os.path.join(results_dir, "info_disclosure", fname)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or len(out) >= limit:
                        break
                    import re as _re
                    m = _re.search(r"https?://\S+", line)
                    url = m.group(0) if m else line
                    row = probe.get(url) or {}
                    if not row:
                        try:
                            pr = urlparse(url if "://" in url else "https://" + url)
                            path_key = (pr.path or "").rstrip("/") or "/"
                            host = (pr.hostname or "").lower()
                            port = pr.port
                            row = {}
                            if port and port not in (80, 443):
                                row = probe.get(f"{host}:{port}|{path_key}") or {}
                            if not row:
                                row = probe.get(f"{host}|{path_key}") or {}
                            if not row and pr.scheme in ("http", "https"):
                                alt_scheme = "https" if pr.scheme == "http" else "http"
                                alt = url.replace(pr.scheme + "://", alt_scheme + "://", 1)
                                row = probe.get(alt) or {}
                        except Exception:
                            row = {}
                    body = row.get("body") if row else None
                    if body is None and "body_preview" in row:
                        body = row.get("body_preview")
                    path_hint = row.get("path") or url
                    if classify_fixed_path_body is not None:
                        clf = classify_fixed_path_body(
                            path_hint,
                            body if row else None,
                            status_code=row.get("status_code"),
                            content_type=row.get("content_type"),
                            body_truncated=bool(row.get("body_truncated")),
                        )
                    else:
                        clf = {"disposition": "PATH_LEAD", "is_content_supported": False, "is_non_exposure": False, "is_path_only": True, "reasons": ["classifier_unavailable"]}
                    disp = clf.get("disposition") or "PATH_LEAD"
                    if clf.get("is_non_exposure"):
                        # Do not promote SPA/WAF/auth/placeholder as INTERESTING
                        continue
                    if disp in ("INCONCLUSIVE", "MALFORMED"):
                        prio = "RESEARCH_CONTEXT"
                        reason = (
                            f"Fixed-path body disposition={disp}. "
                            f"Reasons: {', '.join((clf.get('reasons') or [])[:3])}. "
                            "Needs human review — not confirmed exposure."
                        )
                    elif clf.get("is_content_supported"):
                        prio = "INTERESTING"
                        reason = (
                            f"Content-supported candidate (disposition=CONTENT_SUPPORTED). "
                            f"Reasons: {', '.join((clf.get('reasons') or [])[:3])}. "
                            "Body matches expected structure — NOT a confirmed vulnerability."
                        )
                    else:
                        prio = "INTERESTING"
                        reason = (
                            f"Path lead (disposition={disp}); body unavailable or weak. "
                            "Verify response body is not SPA/WAF before treating as exposure."
                        )
                    out.append({
                        "target": line[:250],
                        "engine": engine,
                        "priority_class": prio,
                        "reason": reason[:500],
                        "stable": None,
                        "details": {"disposition": disp, "reasons": (clf.get("reasons") or [])[:6]},
                    })
        except Exception:
            continue
    return out


def load_surface_context(results_dir):
    """Additive meta context. Never invents findings."""
    meta = os.path.join(results_dir, "meta")
    ctx = {"profile": None, "health": None, "clusters": None, "vocab_sample": []}
    for name, key in (("target_profile.json","profile"),("engine_health.json","health"),("response_clusters.json","clusters")):
        fp = os.path.join(meta, name)
        if os.path.isfile(fp):
            try:
                with open(fp, "r", errors="ignore") as f:
                    ctx[key] = json.load(f)
            except Exception:
                pass
    vp = os.path.join(meta, "vocabulary.json")
    if os.path.isfile(vp):
        try:
            with open(vp, "r", errors="ignore") as f:
                v = json.load(f)
            for term in (v.get("terms") or []):
                if not isinstance(term, dict):
                    continue
                if (term.get("category") or "").upper() in ("BUILD_NOISE", "GENERIC", "COMMON"):
                    continue
                w = term.get("term") or term.get("word")
                if w:
                    ctx["vocab_sample"].append(str(w)[:64])
                if len(ctx["vocab_sample"]) >= 12:
                    break
        except Exception:
            pass
    rank_path = os.path.join(results_dir, "smart-fuzzing", "response_ranking.json")
    if os.path.isfile(rank_path):
        try:
            with open(rank_path, "r", errors="ignore") as f:
                ctx["ranking"] = json.load(f)
        except Exception:
            pass
    return ctx


def render_markdown(entries, target_name, context=None):
    entries = [normalize_entry(e) for e in (entries or [])]
    entries_sorted = sorted(
        entries,
        key=lambda e: (
            PRIORITY_ORDER.get(e.get("priority_class") or "RESEARCH_CONTEXT", 99),
            ENGINE_TIER.get(e.get("engine") or "", 5),
            e.get("target") or "",
        ),
    )

    run_id = os.environ.get("GITHUB_RUN_ID") or os.environ.get("BBCI_RUN_ID") or ""
    engine_counts = {}
    for e in entries_sorted:
        eng = e.get("engine") or "unknown"
        engine_counts[eng] = engine_counts.get(eng, 0) + 1
    lines = [
        "# Hunter Queue",
        "",
        f"Target: {target_name}" if target_name else "",
        f"Run: {run_id}" if run_id else "",
        f"Entries: {len(entries_sorted)} (" + ", ".join(f"{k}={v}" for k, v in sorted(engine_counts.items())) + ")" if entries_sorted else "",
        "",
        "> A changed response is a signal, not a vulnerability. "
        "IDOR-CANDIDATE entries are enumeration evidence, not confirmed "
        "cross-user authorization bypasses. All entries need manual "
        "investigation before being treated as findings.",
        "> Scheme-only historical redirects (http→https same host/path) stay in "
        "historical_validations.jsonl and are not promoted to this queue.",
        "",
    ]

    if context:
        health = (context.get("health") or {})
        prof = (context.get("profile") or {})
        counts = prof.get("counts") or {}
        if health or counts:
            lines += ["## Target surface snapshot", ""]
            if health.get("overall"):
                lines.append(f"**Engine health:** {health.get('overall')}")
            parts = [f"{k}={counts[k]}" for k in ("live_hosts","ports","urls_modeled","endpoints_modeled","response_clusters","observations") if k in counts]
            if parts:
                lines.append("**Counts:** " + ", ".join(parts))
            lines += ["", ""]
        ranking = context.get("ranking") or {}
        if ranking.get("waf_dominated"):
            lines += ["## Adaptive note", "",
                      f"**WAF-dominated responses** ({ranking.get('counts', {})}). "
                      "Further generic path fuzzing may be low information gain.", "", ""]
        clusters = (context.get("clusters") or {}).get("clusters") or []
        if clusters:
            lines += ["## Response intelligence (clusters)", ""]
            for c in clusters[:8]:
                lines.append(f"- **{c.get('classification','?')}** (n={c.get('count',0)})")
            lines += ["", ""]
        vocab = context.get("vocab_sample") or []
        if vocab:
            lines += ["## Target vocabulary (sample)", "", ", ".join(f"`{x}`" for x in vocab), "", ""]

    if not entries_sorted:
        lines.append("No signals reached the hunter queue threshold on this run.")
        return "\n".join(lines) + "\n"

    for i, e in enumerate(entries_sorted, 1):
        stable_note = ""
        if e["stable"] is True:
            stable_note = " (stable across replay)"
        elif e["stable"] is False:
            stable_note = " (unstable across replay — lower confidence)"

        lines += [
            f"## {i}. [{e['priority_class']}] {e['target']}{stable_note}",
            "",
            f"**Source engine:** {e['engine']}",
            "",
            f"**Evidence:** {e['reason']}",
            "",
            "**Suggested next step:** manual verification by a human researcher "
            "(with a second authorized account for any IDOR-CANDIDATE entry).",
            "",
            "---",
            "",
        ]
    return "\n".join(lines)


def _filter_oos_and_demote(entries, results_dir: str, target: str):
    """P0 scope: drop out-of-scope hosts. Demote bare admin login 200 to RESEARCH_CONTEXT."""
    try:
        from pipeline.scope import in_scope_url, resolve_target_domain
    except Exception:
        return entries
    td = (target or "").strip() or (resolve_target_domain(results_dir) or "")
    out = []
    for e in entries:
        e = dict(e)
        url = e.get("target") or ""
        if td and url and url.startswith("http"):
            try:
                if not in_scope_url(url, td, fail_closed=True):
                    continue
            except TypeError:
                if not in_scope_url(url, td):
                    continue
        low = url.lower()
        reason = (e.get("reason") or "").lower()
        # Admin login surface is discovery, not a vuln claim
        if any(x in low for x in ("/login", "/signin", "/sign-in")) and "admin" in low:
            if (e.get("priority_class") or e.get("classification") or "") in ("HIGH_SIGNAL", "LEAD", "INTERESTING"):
                e["priority_class"] = "RESEARCH_CONTEXT"
                e["classification"] = "RESEARCH_CONTEXT"
                e["reason"] = ((e.get("reason") or "") + "; demoted: admin login surface is not a vulnerability").strip("; ")
        # R4: GENERATED/predicted paths are hypotheses — not live-verified endpoints
        disc = e.get("discovery_status")
        if not disc and isinstance(e.get("details"), dict):
            disc = e.get("details", {}).get("discovery_status")
        disc = disc or ""
        if str(disc).upper() == "GENERATED":
            if (e.get("priority_class") or "") in ("HIGH_SIGNAL", "LEAD", "INTERESTING"):
                e["priority_class"] = "RESEARCH_CONTEXT"
                e["reason"] = ((e.get("reason") or "") + "; demoted: GENERATED path hypothesis").strip("; ")
        out.append(e)
    return out



def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--target", default="")
    args = ap.parse_args()

    base_entries = (
        load_detection_evidence(args.results_dir)
        + load_idor_findings(args.results_dir)
        + load_smart_fuzzing_interesting(args.results_dir)
        + load_smart_403_findings(args.results_dir)
        + load_cloud_exposure_findings(args.results_dir)
        + load_historical_validations(args.results_dir)
        + load_representation_diffs(args.results_dir)
        + load_linkfinder_api_routes(args.results_dir)
        + load_id_like_parameters(args.results_dir)
        + load_fixed_path_info_disclosure(args.results_dir)
    )
    base_entries = dedupe_scheme_pairs(base_entries)
    already = {e.get("target") for e in base_entries if e.get("target")}
    entries = base_entries + load_cross_engine_relationships(args.results_dir, exclude_targets=already)

    out_dir = os.path.join(args.results_dir, "detection")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "hunter_queue.md")
    context = load_surface_context(args.results_dir)
    # Normalize first so render never KeyErrors mid-write (open "w" would truncate to 0 bytes).
    entries = [normalize_entry(e) for e in entries]
    entries = _filter_oos_and_demote(entries, args.results_dir, args.target)
    body = render_markdown(entries, args.target, context=context)
    tmp_path = out_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(body)
    os.replace(tmp_path, out_path)

    counts = {}
    for e in entries:
        counts[e.get("priority_class") or "?"] = counts.get(e.get("priority_class") or "?", 0) + 1
    print(f"✅ hunter_queue.md written ({len(entries)} entries: {counts}) -> {out_path}")


if __name__ == "__main__":
    main()
