"""ERROR is not EMPTY, in the dork board's own status line.

On the Doctolib run (41235828335) `github_exposure` and `dorking` both returned ERROR and the dork board printed a
zero beside them with `"status": "OK"`. The repo's own contract says ERROR is not EMPTY: an absence of a result recorded
as a result makes a broken step read as a clean sweep.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import build_smart_dork_board as board  # noqa: E402


def _rd(tmp_path: Path, gh_status, dork_status) -> Path:
    rd = tmp_path / "results"
    (rd / "github_exposure").mkdir(parents=True)
    (rd / "dorking").mkdir(parents=True)
    (rd / "github_exposure" / "summary.json").write_text(json.dumps({"provider_status": gh_status}))
    (rd / "dorking" / "summary.json").write_text(json.dumps({"provider_status": dork_status}))
    return rd


def test_both_upstreams_erroring_is_an_error_not_a_clean_zero(tmp_path):
    report = board.build(_rd(tmp_path, "ERROR", "ERROR"), "doctolib.fr")
    assert report["status"] == "ERROR", report["status"]
    assert "ERROR is not EMPTY" in report["note"], report["note"]
    assert "github_exposure" in report["note"] and "dorking" in report["note"]


def test_one_upstream_erroring_is_an_error(tmp_path):
    report = board.build(_rd(tmp_path, "OK", "ERROR"), "doctolib.fr")
    assert report["status"] == "ERROR"
    assert "dorking" in report["note"]


def test_a_clean_read_is_ok(tmp_path):
    report = board.build(_rd(tmp_path, "OK", "OK"), "doctolib.fr")
    assert report["status"] == "OK"
    assert "ERROR is not EMPTY" not in report["note"]
