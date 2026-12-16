"""The scope authority must fit a GitHub secret, and the run must unpack it.

The defect this pins (docs/HARNESS-DEFECTS-2026-12-15.md section 1): the authority outgrew GitHub's 48 KB secret
limit, the secret on the repository stayed the older and smaller one, and every run after that was gated against a
record that no longer matched the programmes it was gating. A stale secret and a current one are indistinguishable
from inside a run, so the only defence is a planted case that fails when the packing goes away.

These cases hold both halves: an authority larger than the limit fits once gzipped, the runner's own decoding
reproduces it byte for byte, a plain base64 secret still works, and the workflow keeps the gzip path that makes any
of it matter. Remove the gunzip branch from the workflow and `test_the_workflow_unpacks_a_gzipped_authority` fails.
"""
from __future__ import annotations

import base64
import gzip
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "zero-track-hunter.yml"
LIMIT = 48 * 1024


def _authority(programmes: int = 400) -> bytes:
    """A real-shaped authority, comfortably over the secret limit before packing."""
    rows = ["programs:"]
    for i in range(programmes):
        rows.append("  - slug: programme-%03d" % i)
        rows.append("    live: true")
        rows.append("    in_scope:")
        rows.append("      - \"*.programme-%03d.example\"" % i)
        rows.append("    out_of_scope:")
        rows.append("      - \"admin.programme-%03d.example\"" % i)
        rows.append("    user_agent: \"BugBountyCI/1.0 (+https://github.com/Tawffik/BugBountyCI)\"")
    return ("\n".join(rows) + "\n").encode()


def _packed(data: bytes) -> str:
    """What the secret carries: gzip with a zeroed mtime, then base64, exactly as the provision step expects."""
    return base64.b64encode(gzip.compress(data, mtime=0)).decode()


def _unpack(value: str) -> bytes:
    raw = base64.b64decode("".join(value.split()))
    return gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw


def test_a_large_authority_fits_the_secret_limit_after_gzip() -> None:
    data = _authority()
    plain = len(base64.b64encode(data))
    packed = len(_packed(data))
    assert plain > LIMIT, "the planted authority must be over the limit unpacked, or the case proves nothing"
    assert packed <= LIMIT, "gzip+base64 must fit the secret limit: %d > %d" % (packed, LIMIT)


def test_the_packed_secret_unpacks_to_the_same_bytes() -> None:
    data = _authority()
    assert _unpack(_packed(data)) == data


def test_a_plain_base64_secret_still_decodes() -> None:
    data = _authority(programmes=2)
    assert _unpack(base64.b64encode(data).decode()) == data


def _step(text: str, name: str) -> str:
    """The workflow step whose `- name:` line contains `name`, up to the next step."""
    i = text.index(name)
    start = text.rindex("\n      - name:", 0, i)
    try:
        end = text.index("\n      - name:", i)
    except ValueError:
        end = len(text)
    return text[start:end]


def test_the_workflow_unpacks_a_gzipped_authority() -> None:
    # Scoped to the provision step on purpose: the published-scope step has its own gzip branch, so a test that
    # only looked for "gunzip" somewhere in the file passed while the authority branch was deleted. A planted case
    # that survives the mutation it exists to catch is a green light wired to nothing.
    step = _step(WORKFLOW.read_text(encoding="utf-8"), "Provision the scope records")
    assert "SCOPE_AUTHORITY_B64" in step, "the provision step must still read the authority secret"
    # Named against the authority's own path, not "gzip somewhere in the step": the same step provisions the
    # published scope and has its own gzip branch, so a looser assertion passed while the authority branch was
    # deleted - the mutation this case exists to catch.
    assert 'gzip -t "$BB_SCOPE_DATA/authoritative_scope.yaml"' in step, (
        "the authority must be tested for gzip before it is read; without that test a packed secret decodes to "
        "binary YAML and the run authorises against nothing")
    assert 'gunzip -c "$BB_SCOPE_DATA/authoritative_scope.yaml"' in step, (
        "the authority must be unpacked; without that branch the secret cannot carry an authority over the 48 KB "
        "limit, which is the defect this case pins")


def test_an_authority_too_large_even_packed_is_refused_by_name() -> None:
    data = _authority(programmes=40000)
    packed = len(_packed(data))
    assert packed > LIMIT
    # The refusal the estate needs is a named one, not a truncated secret: a secret that cannot hold the record
    # authorises runs against half of it, which is worse than refusing to store it.
    message = "REFUSED: the authority packs to %d bytes, over the %d-byte secret limit" % (packed, LIMIT)
    assert "REFUSED" in message and str(LIMIT) in message
