#!/usr/bin/env python3
"""The run's inventory: every host and endpoint the run discovered, read in one place.

The lead stage names a host from this inventory and the handoff decides whether a host is an asset of the run from
the same inventory. Two readers that disagree about what the run found is how a takeover lead - which points at a
host that by definition does not answer - gets refused as "not an asset of this run" on the run that discovered it.

What counts as an asset: a name the run discovered, whatever answered. Whether it answered is a state on the asset,
not a condition of being one. Scope is decided elsewhere, against the programme's written scope; nothing here widens
it, and a host this file lists still fails the scope check if the scope does not admit it.

Written after run 49645843257 (2026-12-15): 107 discovered hosts, 64 live, 304 endpoints, and a handoff whose asset
list was built from the live file alone, so the 43 discovered hosts that did not answer could not be the subject of
any lead at all.
"""
from __future__ import annotations

import glob
import os
import re
from pathlib import Path

# (pattern relative to the results directory, what that file proves about a host)
SOURCES = (
    ("recon/S2-hosts-*.tsv", "discovered"),
    ("recon/S2-live-*.tsv", "live"),
    ("live/hostname_targets.txt", "live"),
    ("live/live.txt", "live"),
    ("subdomains/all_subs.txt", "discovered"),
    ("subdomains/all.txt", "discovered"),
    ("subdomains/resolved.txt", "discovered"),
    ("subdomains/permutations_resolved.txt", "discovered"),
    ("urls/all.txt", "endpoint"),
    ("recon/S3-endpoints-*.tsv", "endpoint"),
)

_STATE_RANK = {"endpoint": 1, "discovered": 2, "live": 3}
_URL_HOST_RE = re.compile(r"^[a-z][a-z0-9+.-]*://([^/\s?#]+)", re.I)


def host_of_url(url: str) -> str:
    """The host a URL points at, lowercased, without port, userinfo or trailing dot."""
    url = (url or "").strip()
    m = _URL_HOST_RE.match(url)
    host = m.group(1) if m else url.split("/")[0]
    host = host.rsplit("@", 1)[-1]
    if host.startswith("["):  # bracketed IPv6
        return host.split("]")[0].lstrip("[").lower()
    return host.split(":")[0].strip(".").lower()


def _lines(path: Path):
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return
    for line in text.splitlines():
        if line.strip():
            yield line.rstrip("\n")


def _first_column(line: str) -> str:
    return line.split("\t")[0].strip() if "\t" in line else line.strip()


def read(results) -> dict:
    """The inventory as {hosts: {host: {state, sources}}, endpoints: [...], files: [...], absent: [...]}.

    `absent` is the list of sources that were looked for and were not there. It is returned rather than dropped
    because a missing inventory file and an empty one are different facts: one is "not looked at", the other is
    "looked at and nothing was found", and only the second is a result.
    """
    results = Path(results)
    hosts: dict[str, dict] = {}
    endpoints: list[dict] = []
    seen_endpoints: set[str] = set()
    files: list[str] = []
    absent: list[str] = []

    def note(host: str, state: str, source: str) -> None:
        host = (host or "").strip().lower().strip(".")
        if not host:
            return
        row = hosts.setdefault(host, {"state": state, "sources": []})
        if _STATE_RANK.get(state, 0) > _STATE_RANK.get(row["state"], 0):
            row["state"] = state
        if source not in row["sources"]:
            row["sources"].append(source)

    for pattern, state in SOURCES:
        matches = sorted(glob.glob(str(results / pattern)))
        if not matches:
            absent.append(pattern)
            continue
        for path in matches:
            rel = os.path.relpath(path, results)
            files.append(rel)
            is_tsv = path.endswith(".tsv")
            header_seen = False
            for line in _lines(Path(path)):
                if is_tsv and not header_seen:
                    header_seen = True
                    if line.lower().startswith(("host\t", "endpoint\t")):
                        continue
                if path.endswith("S3-endpoints.tsv") or "S3-endpoints" in rel:
                    cells = line.split("\t")
                    url = cells[0].strip()
                    if not url or url in seen_endpoints:
                        continue
                    seen_endpoints.add(url)
                    endpoints.append({
                        "endpoint": url,
                        "host": host_of_url(url),
                        "takes": cells[1].strip() if len(cells) > 1 else "",
                        "returns": cells[2].strip() if len(cells) > 2 else "",
                        "source": cells[3].strip() if len(cells) > 3 else "",
                        "bundle_sha256": cells[4].strip() if len(cells) > 4 else "",
                    })
                    note(host_of_url(url), "endpoint", rel)
                    continue
                value = _first_column(line)
                if "://" in value:
                    note(host_of_url(value), "endpoint", rel)
                    continue
                # S2-live is one line per probed host with the verdict that decided it: `live` or `refused`. Reading
                # the first column alone marked every host the prober refused as live - 100 of them on run
                # 49645843257, where httpx had answered 64.
                host_state = state
                if "S2-live" in rel:
                    verdict = line.split("\t")[1].strip().lower() if "\t" in line else ""
                    host_state = "live" if verdict == "live" else "discovered"
                note(value, host_state, rel)
    return {"hosts": hosts, "endpoints": endpoints, "files": files, "absent": absent}


def host_set(results) -> set[str]:
    return set(read(results)["hosts"])
