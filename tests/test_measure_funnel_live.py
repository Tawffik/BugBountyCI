"""The funnel measurement has one definition of `live`, and it is the one the report prints.

A run's tree holds three files that look like a live count. On run 49649482239 they were 100 (recon S2-live, an httpx
answer matched to a scope-passing host), 117 (live/verified.txt, before the scope check) and 327 (live/live.txt, URLs
including bare IP literals) - and the report published the 327 as "Live hosts (httpx)". The instrument that produces the
numbers I report must not make the same mistake, so this test plants all three and checks which one is called live.
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import measure_funnel  # noqa: E402


def _results(tmp_path):
    r = tmp_path / "results" / "run"
    (r / "recon").mkdir(parents=True)
    (r / "live").mkdir(parents=True)
    (r / "recon" / "S2-hosts-2026-12-16.tsv").write_text(
        "host\tsource\tscope\n" + "".join(f"h{i}.example.com\tsubfinder\tin scope\n" for i in range(4)),
        encoding="utf-8")
    (r / "recon" / "S2-live-2026-12-16.tsv").write_text(
        "host\tverdict\ttechnique\tstatus\tdetail\n" + "".join(f"h{i}.example.com\tlive\thttpx\t200\tok\n" for i in range(2)),
        encoding="utf-8")
    # Two rows name a path and three are a bare host root: a host that answered is not an endpoint, and the funnel
    # counts the two apart rather than calling all five "endpoints".
    (r / "recon" / "S3-endpoints-2026-12-16.tsv").write_text(
        "endpoint\ttakes\treturns\tsource\n"
        + "".join(f"https://h{i}.example.com/api\tnone\tnone\tkatana\n" for i in range(2))
        + "".join(f"https://h{i}.example.com\tnone\tnone\tkatana\n" for i in range(2, 5)),
        encoding="utf-8")
    (r / "live" / "verified.txt").write_text("".join(f"https://h{i}.example.com\n" for i in range(3)), encoding="utf-8")
    (r / "live" / "live.txt").write_text("".join(f"http://1.2.3.{i}\n" for i in range(7)), encoding="utf-8")
    return r


def test_live_is_the_recon_stages_measurement_and_the_others_are_named(tmp_path):
    out = measure_funnel.funnel_from_artifact(str(_results(tmp_path)))
    assert out["live"]["value"] == 2, out["live"]
    assert out["live"]["instrument"].startswith("recon/S2-live"), out["live"]
    assert "scope-passing" in out["live"]["definition"], out["live"]
    assert out["hosts_in_scope"]["value"] == 4
    assert out["endpoints"]["value"] == 2, out["endpoints"]
    assert out["endpoints"]["host_roots"] == 3, out["endpoints"]
    assert out["endpoints"]["rows"] == 5, out["endpoints"]
    assert "host root" in out["endpoints"]["definition"], out["endpoints"]
    named = out["named_not_live"]
    assert named["live/verified.txt"]["value"] == 3
    assert named["live/live.txt"]["value"] == 7
    assert "not a host count" in named["live/live.txt"]["what_it_is"]


def test_a_missing_recon_record_is_not_a_zero(tmp_path):
    r = _results(tmp_path)
    (r / "recon" / "S2-live-2026-12-16.tsv").unlink()
    out = measure_funnel.funnel_from_artifact(str(r))
    assert "live" not in out, "a live count that was never written must not appear as a number"
    assert out["named_not_live"]["live/verified.txt"]["value"] == 3
