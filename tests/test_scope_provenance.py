"""The run has to say which scope authority it decided with, and how old that copy is.

Seeded for 2026-12-15: `records_ref` and `built_on` sat in the authority and were read by nobody, so
the age of the file the gate decided with was invisible.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "scope_provenance.py"

AUTH = """# generated
version: 2
generated:
  records_dir: Tawffik/bounty-targets/programmes
  records_ref: 6d40de020
  records_read: 52
  built_on: '2026-12-15'
programs:
- id: example
  in_scope:
  - pattern: example.com
"""


def _scope(tmp_path, text=AUTH):
    d = tmp_path / "scope"
    d.mkdir()
    (d / "authoritative_scope.yaml").write_text(text)
    return d


def test_it_writes_the_provenance_where_gate_0_can_read_it(tmp_path):
    scope = _scope(tmp_path)
    results = tmp_path / "results"
    proc = subprocess.run([sys.executable, str(SCRIPT), "--results", str(results),
                           "--dir", str(scope), "--source", "clone"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    doc = json.loads((results / "meta" / "scope_provenance.json").read_text())
    assert doc["source"] == "clone"
    assert doc["records_ref"] == "6d40de020"
    assert doc["built_on"] == "2026-12-15"
    assert doc["age_days"] == (__import__("datetime").date.today()
                               - __import__("datetime").date(2026, 12, 15)).days
    assert doc["patterns"] == 1
    assert len(doc["sha256"]) == 64
    assert "records_ref=6d40de020" in proc.stdout and "source=clone" in proc.stdout


def test_an_unrecorded_build_is_reported_as_absent_not_hidden(tmp_path):
    scope = _scope(tmp_path, AUTH.replace("  records_ref: 6d40de020\n", ""))
    proc = subprocess.run([sys.executable, str(SCRIPT), "--results", str(tmp_path / "r"),
                           "--dir", str(scope)], capture_output=True, text=True)
    assert proc.returncode == 0
    assert "records_ref=absent" in proc.stdout


def test_a_missing_authority_is_a_failure(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    proc = subprocess.run([sys.executable, str(SCRIPT), "--results", str(tmp_path / "r"),
                           "--dir", str(empty)], capture_output=True, text=True)
    assert proc.returncode == 1
    assert not (tmp_path / "r" / "meta" / "scope_provenance.json").exists()
