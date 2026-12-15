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
    first_doc = json.loads(pin.read_text())
    first = first_doc["pins"][first_doc["current"]]
    again = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin),
                            "--bbci-commit", first["bbci_commit"]],
                           capture_output=True, text=True)
    assert again.returncode == 0
    assert "unchanged" in again.stdout
    after = json.loads(pin.read_text())["pins"][first["bbci_commit"]]
    assert after["published_at"] == first["published_at"]
    (scope / "authoritative_scope.yaml").write_text(
        (scope / "authoritative_scope.yaml").read_text().replace("example.com", "example.org"))
    changed = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin),
                              "--bbci-commit", "e" * 40], capture_output=True, text=True)
    assert changed.returncode == 0
    assert "published" in changed.stdout
    doc = json.loads(pin.read_text())
    assert doc["pins"]["e" * 40]["sha256"] != first["sha256"]
    assert doc["current"] == "e" * 40


def test_check_mode_fails_when_the_pin_is_out_of_date(tmp_path):
    scope = _authority(tmp_path, "2026-12-15")
    pin = _pin(tmp_path, scope)
    (scope / "authoritative_scope.yaml").write_text(
        (scope / "authoritative_scope.yaml").read_text().replace("example.com", "example.org"))
    r = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin), "--check"],
                       capture_output=True, text=True)
    assert r.returncode == 1
    assert "OUT OF DATE" in r.stdout


# --- the pin is a history keyed by commit, not a snapshot -------------------------------------

def test_a_consumer_asking_about_an_older_commit_still_gets_an_answer(tmp_path):
    """SRA pins a bbci_commit. A snapshot cannot answer for a commit that is not the current pin."""
    scope = _authority(tmp_path, "2026-12-15")
    pin = tmp_path / "pin.json"
    first = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin),
                            "--bbci-commit", "a" * 40], capture_output=True, text=True)
    assert first.returncode == 0, first.stdout + first.stderr
    (scope / "authoritative_scope.yaml").write_text(
        (scope / "authoritative_scope.yaml").read_text().replace("example.com", "example.org"))
    second = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin),
                             "--bbci-commit", "b" * 40], capture_output=True, text=True)
    assert second.returncode == 0, second.stdout + second.stderr

    doc = json.loads(pin.read_text())
    assert set(doc["pins"]) == {"a" * 40, "b" * 40}, doc["pins"]
    assert doc["current"] == "b" * 40
    assert len(doc["by_sha256"]) == 2

    for commit in ("a" * 40, "b" * 40):
        r = subprocess.run([sys.executable, str(PIN), "--lookup", commit, "--out", str(pin)],
                           capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
        assert json.loads(r.stdout)["bbci_commit"] == commit


def test_a_lookup_by_sha256_finds_the_commit(tmp_path):
    scope = _authority(tmp_path, "2026-12-15")
    pin = _pin(tmp_path, scope)
    doc = json.loads(pin.read_text())
    sha = doc["pins"][doc["current"]]["sha256"]
    r = subprocess.run([sys.executable, str(PIN), "--lookup", sha, "--out", str(pin)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["sha256"] == sha


def test_a_commit_with_no_attestation_says_so_and_does_not_guess(tmp_path):
    scope = _authority(tmp_path, "2026-12-15")
    pin = _pin(tmp_path, scope)
    r = subprocess.run([sys.executable, str(PIN), "--lookup", "c" * 40, "--out", str(pin)],
                       capture_output=True, text=True)
    assert r.returncode == 2, r.stdout
    assert "cannot measure" in r.stderr


def test_the_current_entry_is_what_the_gate_compares_against(tmp_path):
    """--check compares the records with `current`, not with HEAD: in CI HEAD is a merge commit."""
    scope = _authority(tmp_path, "2026-12-15")
    pin = tmp_path / "pin.json"
    subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin),
                    "--bbci-commit", "d" * 40], capture_output=True, text=True)
    ok = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin), "--check"],
                        capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout
    (scope / "authoritative_scope.yaml").write_text(
        (scope / "authoritative_scope.yaml").read_text().replace("example.com", "example.net"))
    stale = subprocess.run([sys.executable, str(PIN), "--dir", str(scope), "--out", str(pin), "--check"],
                           capture_output=True, text=True)
    assert stale.returncode == 1
    assert "OUT OF DATE" in stale.stdout


def test_a_v1_single_object_is_read_as_history(tmp_path):
    scope = _authority(tmp_path, "2026-12-15")
    pin = tmp_path / "pin.json"
    pin.write_text(json.dumps({"schema": "bugbountyci.scope_authority_pin.v1",
                               "sha256": "f" * 64, "records_ref": "abc", "built_on": "2026-12-15",
                               "scope_data_commit": "e" * 40, "published_at": "x",
                               "bbci_commit": "0" * 40}))
    r = subprocess.run([sys.executable, str(PIN), "--lookup", "0" * 40, "--out", str(pin)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["sha256"] == "f" * 64
