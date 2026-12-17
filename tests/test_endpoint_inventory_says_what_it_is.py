"""An inventory row has to say which run printed it and what kind of row it is.

Run 49923903214's `recon/S3-endpoints-2026-12-16.tsv` held 138 rows. 33 were a bare host root, 106 were labelled
`katana` although only 3 of them appear in `urls/katana.txt` (a different katana invocation wrote that file), and 44
named a host the run's own probe file never mentions. Every reader counted 138 as "endpoints".
"""
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import measure_funnel  # noqa: E402
import recon_stage  # noqa: E402

HEADER = "endpoint\ttakes\treturns\tsource\tbundle_sha256\tbundle_date\tinvocation\thost_status\tendpoint_kind\n"


def test_a_host_root_is_not_a_path():
    assert recon_stage._endpoint_kind("https://a.example") == "host root"
    assert recon_stage._endpoint_kind("https://a.example/") == "host root"
    assert recon_stage._endpoint_kind("https://a.example/api/v1") == "path"


def test_not_probed_is_not_the_same_sentence_as_not_live():
    assert recon_stage._host_status("a.example", {"a.example"}, {"a.example", "b.example"}) == "live"
    assert recon_stage._host_status("b.example", {"a.example"}, {"a.example", "b.example"}) == "probed, no live answer"
    assert recon_stage._host_status("c.example", {"a.example"}, {"a.example", "b.example"}) == "not probed"


def test_the_funnel_counts_paths_and_names_the_rows_it_left_out(tmp_path):
    f = tmp_path / "S3-endpoints-2026-12-16.tsv"
    f.write_text(HEADER + "\n".join([
        "https://a.example\tno query\tnot measured\tkatana\t\t\tkatana(live-hosts)\tlive\thost root",
        "https://a.example/api\tid\tnot measured\tkatana\t\t\tkatana(live-hosts)\tlive\tpath",
        "https://never-probed.example/api\tno query\tnot measured\tkatana\t\t\tkatana(live-hosts)\tnot probed\tpath",
    ]) + "\n")
    split = measure_funnel.endpoint_split(f)
    assert split == {"paths": 2, "host_roots": 1, "host_not_probed": 1, "rows": 3}


def test_an_artifact_without_the_new_columns_is_read_by_asking_the_probe_file(tmp_path):
    old = tmp_path / "S3-endpoints-2026-12-15.tsv"
    old.write_text("endpoint\ttakes\treturns\tsource\tbundle_sha256\tbundle_date\n"
                   "https://a.example/api\tno query\tnot measured\tkatana\t\t\n"
                   "https://quiet.example/api\tno query\tnot measured\tkatana\t\t\n")
    split = measure_funnel.endpoint_split(old, {"a.example"})
    assert split["paths"] == 2 and split["host_roots"] == 0 and split["host_not_probed"] == 1
