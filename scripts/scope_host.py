#!/usr/bin/env python3
"""Compat wrapper — prefer pipeline.scope (P0 Scope Firewall)."""
from __future__ import annotations
import sys
from pathlib import Path
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
from pipeline.scope import host_of, in_scope_host, in_scope_url, normalize_domain  # noqa: F401

def host_in_scope(host: str, target: str) -> bool:
    return in_scope_host(host, target, fail_closed=True)

def url_host(url: str) -> str | None:
    h = host_of(url)
    return h or None
