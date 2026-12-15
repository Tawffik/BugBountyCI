"""The register must not rot: a check cannot be listed without a way to prove it.

The rule this enforces, in the words it is enforced in: a case green on both sides is
decoration, and a case must be built in an environment where the thing it forbids is
actually absent - a "no checkout beside this one" case in a tempdir under /tmp passed for
the wrong reason on a machine that had a checkout in /tmp. Every check this lane has found off carries a mutation - the smallest edit
that switches it off - and a planted case that must go red when it is off. If a
mutation stops applying because the code moved, this test fails rather than the proof
quietly disappearing.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import instrument_audit as ia  # noqa: E402


def test_every_mutation_names_a_check_the_audit_can_see() -> None:
    invoked = ia.invoked_scripts()
    for name in ia.MUTATIONS:
        assert name in invoked, f"{name} has a mutation but no workflow calls it"


def test_every_off_check_is_either_proved_here_or_named_where_it_is_proved() -> None:
    unaccounted = sorted(set(ia.OFF) - set(ia.MUTATIONS) - set(ia.OFF_PROVED_ELSEWHERE))
    assert not unaccounted, (
        f"checks found off with no proof and no pointer to one: {unaccounted}"
    )
    for name, where in ia.OFF_PROVED_ELSEWHERE.items():
        assert (ROOT / where.split(" ")[0]).is_file(), f"{name}: {where} does not exist"


def test_every_mutation_applies_and_has_a_case() -> None:
    for name, spec in ia.MUTATIONS.items():
        path = ROOT / spec["file"]
        assert path.is_file(), f"{name}: {spec['file']} does not exist"
        assert spec["old"] in path.read_text(encoding="utf-8"), (
            f"{name}: the mutation no longer applies - the code it targets moved, so the "
            f"proof is stale rather than passing"
        )
        test_file = ROOT / spec["test"].split("::")[0]
        assert test_file.is_file(), f"{name}: planted case {spec['test']} does not exist"
        assert spec["test"].split("::")[1] in test_file.read_text(encoding="utf-8"), (
            f"{name}: {spec['test'].split('::')[1]} is not in {test_file}"
        )


def test_the_audit_counts_checks_from_the_workflows_not_from_a_list() -> None:
    """The population comes from what the workflows call, so a new check appears."""
    invoked = ia.invoked_scripts()
    assert "phase_gate.py" in invoked
    assert any(w.startswith("zero-track-hunter") for w in invoked["phase_gate.py"])
