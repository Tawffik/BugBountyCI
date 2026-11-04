"""Shared authorized-scope helpers for Zero Track.

Single rule for host/URL membership relative to an authorized apex domain.
Used by historical pivot, parameter intelligence consumers, and tests.
"""
from __future__ import annotations

import json
import os
from typing import Optional
from urllib.parse import urlparse


def normalize_domain(d: str | None) -> str:
    if not d:
        return ""
    return d.lower().strip().strip(".").lstrip(".")


def host_of(url_or_host: str) -> str:
    s = (url_or_host or "").strip()
    if not s:
        return ""
    if "://" not in s and "/" not in s and " " not in s:
        return normalize_domain(s)
    try:
        return normalize_domain(urlparse(s).hostname or "")
    except Exception:
        return ""


def in_scope_host(host: str, target_domain: str | None, *, fail_closed: bool = True) -> bool:
    """True if host is the apex or a subdomain of target_domain.

    Rejects example.com.evil.com style suffix tricks.
    Empty target_domain → False when fail_closed (P0 Scope Firewall).
    """
    td = normalize_domain(target_domain)
    if not td:
        return not fail_closed
    h = normalize_domain(host)
    if not h:
        return False
    return h == td or h.endswith("." + td)


def in_scope_url(url: str, target_domain: str | None, *, fail_closed: bool = True) -> bool:
    """Relative paths (/...) are in scope only when target is known; absolute need host match."""
    u = (url or "").strip()
    if not u:
        return False
    td = normalize_domain(target_domain)
    if u.startswith("/") and not u.startswith("//"):
        # relative path — in scope only if we have an authorized target
        return bool(td) if fail_closed else True
    return in_scope_host(host_of(u), target_domain, fail_closed=fail_closed)


def require_in_scope_url(url: str, target_domain: str | None) -> bool:
    """Active-request gate: False → do not send HTTP."""
    return in_scope_url(url, target_domain, fail_closed=True)


def resolve_target_domain(
    results_dir: str | None = None,
    *,
    explicit: str | None = None,
    env: dict | None = None,
) -> Optional[str]:
    """Resolution order: explicit → target_profile/target.txt → TARGET env.

    Preferring on-disk profile over process env prevents cross-test / cross-run
    TARGET pollution from overriding the authorized apex for a results tree.
    """
    if explicit and explicit.strip():
        return normalize_domain(explicit)
    if results_dir:
        profile = os.path.join(results_dir, "meta", "target_profile.json")
        if os.path.isfile(profile):
            try:
                data = json.load(open(profile, encoding="utf-8"))
                for key in ("target", "domain", "authorized_domain"):
                    v = data.get(key)
                    if isinstance(v, str) and v.strip():
                        return normalize_domain(v)
            except Exception:
                pass
        for rel in ("target.txt", "meta/target.txt"):
            p = os.path.join(results_dir, rel)
            if os.path.isfile(p):
                try:
                    line = open(p, encoding="utf-8", errors="replace").readline().strip()
                    if line:
                        return normalize_domain(line.split()[0])
                except Exception:
                    pass
    env = env if env is not None else os.environ
    t = (env.get("TARGET") or "").strip()
    if t:
        return normalize_domain(t)
    return None


def redirect_target_in_scope(location_header: str, target_domain: str | None, current_url: str = "") -> bool:
    """Validate HTTP Location against scope (relative → same host policy via current_url)."""
    loc = (location_header or "").strip()
    if not loc:
        return False
    if loc.startswith("/") and not loc.startswith("//"):
        # relative redirect — in scope iff current host is in scope
        return in_scope_url(current_url, target_domain) if current_url else in_scope_url(loc, target_domain)
    if loc.startswith("//"):
        loc = "https:" + loc
    return in_scope_url(loc, target_domain)


def annotate_scope(url: str, target_domain: str | None, *, fail_closed: bool = True) -> dict:
    """Return scope metadata for a URL (P0 audit R1). Does not perform network I/O."""
    td = normalize_domain(target_domain)
    host = host_of(url)
    ok = in_scope_url(url, target_domain, fail_closed=fail_closed)
    if not td:
        reason = "empty_target_fail_closed" if fail_closed else "empty_target_open"
    elif not host and (url or "").strip().startswith("/"):
        reason = "relative_path" if ok else "relative_without_target"
    elif ok:
        reason = "apex_or_subdomain"
    else:
        reason = "host_out_of_scope"
    return {
        "root_target": td or None,
        "normalized_hostname": host or None,
        "scope_status": "in_scope" if ok else "out_of_scope",
        "scope_reason": reason,
    }


def filter_urls_in_scope(
    records: list,
    *,
    target_domain: str | None,
    url_keys: tuple = ("url", "input", "target"),
    fail_closed: bool = True,
) -> tuple[list, list]:
    """Split records into (kept_in_scope, rejected_out_of_scope).

    Each rejected item is a shallow copy with scope annotation fields added.
    """
    kept: list = []
    rejected: list = []
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        url = ""
        for k in url_keys:
            v = rec.get(k)
            if isinstance(v, str) and v.strip():
                url = v.strip()
                break
        ann = annotate_scope(url, target_domain, fail_closed=fail_closed)
        row = dict(rec)
        row.update(ann)
        if ann["scope_status"] == "in_scope":
            kept.append(row)
        else:
            rejected.append(row)
    return kept, rejected

