"""The published pin has to be where the documented URL serves it, and say what it is.

Seeded for 2026-12-15: the URL was given to another lane as live while the file existed only on a
branch, and it served 404 twice. A file that only a branch serves is a promise, not a publication.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = ROOT / "scope" / "PUBLISHED_SCOPE.json"
CHECK = ROOT / "scripts" / "check_published_pin.py"


def test_the_pin_is_in_the_tree_at_the_documented_path():
    assert PIN.is_file(), (
        "scope/PUBLISHED_SCOPE.json is the file consumers read at "
        "https://raw.githubusercontent.com/Tawffik/BugBountyCI/main/scope/PUBLISHED_SCOPE.json; "
        "without it in the tree that URL is a promise, not a contract")


def test_every_entry_carries_its_own_identity():
    doc = json.loads(PIN.read_text())
    assert doc["schema"].endswith(".v3"), doc["schema"]
    assert doc["current"] in doc["entries"], "current must name an entry"
    for sha, entry in doc["entries"].items():
        assert entry["sha256"] == sha, "the key is the entry's own sha256"
        for field in ("records_ref", "built_on", "authority_repo", "authority_commit", "bbci_commit"):
            assert field in entry, f"{sha[:12]} has no {field}"
        assert entry["records_ref"], "an entry with no records_ref cannot be traced to its records"
        assert entry["authority_repo"] and entry["authority_commit"], (
            "an entry with no authority_repo/authority_commit does not say which file it is")


def test_the_indexes_point_at_entries_that_exist():
    doc = json.loads(PIN.read_text())
    for index, field in (("by_records_ref", "records_ref"),
                         ("by_authority_commit", "authority_commit"),
                         ("by_bbci_commit", "bbci_commit")):
        for value, sha in doc.get(index, {}).items():
            assert sha in doc["entries"], f"{index}[{value}] points at a missing entry"
            assert doc["entries"][sha][field] == value, f"{index}[{value}] disagrees with the entry"


def test_a_served_pin_that_disagrees_with_the_tree_is_refused(tmp_path):
    served = tmp_path / "served.json"
    served.write_text(json.dumps({"schema": "x.v3", "current": "f" * 64, "entries": {}}))
    r = subprocess.run([sys.executable, str(CHECK), "--served", str(served), "--tree", str(PIN)],
                       capture_output=True, text=True)
    assert r.returncode == 1
    assert "not the pin this tree publishes" in r.stdout


def test_the_tree_against_itself_passes(tmp_path):
    r = subprocess.run([sys.executable, str(CHECK), "--served", str(PIN), "--tree", str(PIN)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
