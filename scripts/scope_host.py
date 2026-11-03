#!/usr/bin/env python3
"""Hostname scope helpers — only target and its subdomains."""
from __future__ import annotations

import re
from urllib.parse import urlparse

IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def base_domain(target: str) -> str:
    t = (target or "").lower().strip().strip(".")
    return t


def host_in_scope(host: str, target: str) -> bool:
    h = (host or "").lower().strip().strip(".")
    t = base_domain(target)
    if not h or not t or IP_RE.match(h):
        return False
    return h == t or h.endswith("." + t)


def url_host(url: str) -> str | None:
    u = (url or "").strip()
    if not u or u.startswith("#"):
        return None
    if "://" not in u:
        u = "https://" + u
    try:
        h = urlparse(u).hostname
    except Exception:
        return None
    return (h or "").lower() if h else None
