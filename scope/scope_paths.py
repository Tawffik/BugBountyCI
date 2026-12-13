"""Where the scope records live.

`authoritative_scope.yaml`, `published_scope.yaml`, `approvals.yaml` and
`targets-bb.txt` name live programmes and the hosts a run may touch. They are
data, not source, so they are not in this repository: a public checkout must not
hand anyone the map of what this estate is pointed at.

Set BB_SCOPE_DATA to the directory that holds them. There is no fallback to a
copy in the tree, on purpose: a missing path has to stop the run rather than let
it proceed on a stale or absent authority.
"""
from __future__ import annotations

import os

ENV = "BB_SCOPE_DATA"

AUTHORITY = "authoritative_scope.yaml"
PUBLISHED = "published_scope.yaml"
APPROVALS = "approvals.yaml"
TARGETS = "targets-bb.txt"


class ScopeDataMissing(RuntimeError):
    """The scope records are not where the environment says they are."""


def data_dir() -> str:
    d = os.environ.get(ENV)
    if not d:
        raise ScopeDataMissing(
            f"{ENV} is not set. The scope records are not in this repository; point "
            f"{ENV} at the directory that holds {AUTHORITY}, {PUBLISHED}, {APPROVALS} "
            f"and {TARGETS}. Failing closed.")
    if not os.path.isdir(d):
        raise ScopeDataMissing(f"{ENV}={d} is not a directory. Failing closed.")
    return d


def path(name: str) -> str:
    return os.path.join(data_dir(), name)


def authority() -> str:
    return path(AUTHORITY)


def published() -> str:
    return path(PUBLISHED)


def approvals() -> str:
    return path(APPROVALS)
