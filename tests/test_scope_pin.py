"""The copy this run decides with is compared against the producer's published pin, not against itself.

Seeded for 2026-12-15: nothing compared the provisioned authority with the file it was copied from, so
a scope that narrowed stayed allowed until somebody re-pasted the secret.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / "scripts" / "publish_scope_hash.py"
CHECK = ROOT / "scripts" / "check_scope_pin.py"


def _authority(tmp_path, built_on, records_ref="6d40de020", host="example.com"):
    d = tmp_path / "scope"
    d.mkdir(exist_ok=True)
    (d / "authoritative_scope.yaml").write_text(
        "version: 2\ngenerated:\n  records_ref: %s\n  built_on: '%s'\nprograms:\n- id: p\n"
        "  in_scope:\n  - pattern: %s\n" % (records_ref, built_on, host))
    return d


def _pin(tmp_path, scope, out="pin.json"):
    p = tmp_path / out
    r = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(p)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    return p


def _check(scope, pin):
    return subprocess.run([sys.executable, str(CHECK), "--dir", str(scope), "--pin", str(pin)],
                          capture_output=True, text=True)


def test_the_published_copy_passes(tmp_path):
    scope = _authority(tmp_path, "2026-12-15")
    r = _check(scope, _pin(tmp_path, scope))
    assert r.returncode == 0, r.stdout
    assert "scope pin: OK" in r.stdout


def test_a_copy_older_than_the_pin_fails_the_run(tmp_path):
    published = _authority(tmp_path, "2026-12-15")
    pin = _pin(tmp_path, published)
    stale = _authority(tmp_path, "2026-11-01")
    r = _check(stale, pin)
    assert r.returncode == 1, r.stdout
    assert "stale" in r.stdout


def test_a_copy_newer_than_the_pin_warns_and_passes(tmp_path):
    published = _authority(tmp_path, "2026-12-15")
    pin = _pin(tmp_path, published)
    newer = _authority(tmp_path, "2026-12-20")
    r = _check(newer, pin)
    assert r.returncode == 0, r.stdout
    assert "WARN" in r.stdout and "has not caught up" in r.stdout


def test_no_readable_pin_warns_rather_than_passing_silently(tmp_path):
    scope = _authority(tmp_path, "2026-12-15")
    r = _check(scope, tmp_path / "absent.json")
    assert r.returncode == 0, r.stdout
    assert "WARN no published pin" in r.stdout


def test_the_pin_is_rewritten_only_when_the_facts_change(tmp_path):
    scope = _authority(tmp_path, "2026-12-15")
    pin = _pin(tmp_path, scope)
    first = json.loads(pin.read_text())
    again = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin)],
                           capture_output=True, text=True)
    assert again.returncode == 0
    assert "unchanged" in again.stdout
    assert json.loads(pin.read_text())["published_at"] == first["published_at"]
    (scope / "authoritative_scope.yaml").write_text(
        (scope / "authoritative_scope.yaml").read_text().replace("example.com", "example.org"))
    changed = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin)],
                             capture_output=True, text=True)
    assert changed.returncode == 0
    assert "published" in changed.stdout
    assert json.loads(pin.read_text())["sha256"] != first["sha256"]


def test_check_mode_fails_when_the_pin_is_out_of_date(tmp_path):
    scope = _authority(tmp_path, "2026-12-15")
    pin = _pin(tmp_path, scope)
    (scope / "authoritative_scope.yaml").write_text(
        (scope / "authoritative_scope.yaml").read_text().replace("example.com", "example.org"))
    r = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 1
    assert "OUT OF DATE" in r.stdout
