"""The endpoints section may not assert a section its statuses do not support.

Run 49923903214: `## Live AI Endpoints`, then ten URLs. Five were the same 151-byte 401 and five the same 263-byte 403,
all behind Cloudflare Bot Management - two host-level answers and no path-level evidence at all.
"""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

import ai_infra_section  # noqa: E402

BOT = {"tech": ["Cloudflare", "Cloudflare Bot Management"]}


def row(url, status, length, path):
    return {"url": url, "path": path, "status_code": status, "content_length": length, **BOT}


def test_a_repeated_status_and_length_collapses_to_one_host_level_answer_that_says_how_many_paths():
    rows = [row(f"https://push.example/v1/{p}", 401, 151, f"/v1/{p}")
            for p in ("models", "chat", "embeddings", "completions", "audio")]
    lines = ai_infra_section.section(rows)
    body = [l for l in lines if l.startswith("- ")]
    assert len(body) == 1, body
    assert "5 paths returned the same 401 (151 bytes" in body[0]
    assert "one host-level answer, not 5 endpoints" in body[0]
    assert "Cloudflare Bot Management" in body[0]


def test_the_heading_never_asserts_that_endpoints_are_live():
    lines = ai_infra_section.section([row("https://a.example/v1/models", 403, 263, "/v1/models")])
    assert lines[0] == "## AI Endpoints Probed"
    assert "Live" not in lines[0]


def test_two_hosts_with_different_answers_print_as_two_answers():
    rows = ([row(f"https://push.example/v1/{p}", 401, 151, f"/v1/{p}") for p in ("a", "b")]
            + [row(f"https://mta.example/v1/{p}", 403, 263, f"/v1/{p}") for p in ("a", "b")])
    body = [l for l in ai_infra_section.section(rows) if l.startswith("- ")]
    assert len(body) == 2, body
    assert any("push.example" in l and "401" in l for l in body)
    assert any("mta.example" in l and "403" in l for l in body)


def test_a_path_whose_answer_differs_from_its_host_is_its_own_evidence():
    rows = [row("https://a.example/v1/models", 403, 263, "/v1/models"),
            row("https://a.example/v1/chat", 200, 9000, "/v1/chat")]
    body = [l for l in ai_infra_section.section(rows) if l.startswith("- ")]
    assert len(body) == 2, body
    assert any("evidence about this path" in l and "200" in l for l in body)


def test_no_rows_says_none_rather_than_printing_an_empty_heading():
    assert ai_infra_section.section([]) == ["## AI Endpoints Probed", "", "none: no endpoint answered"]


def test_a_missing_endpoints_file_is_an_error_not_an_empty_section(tmp_path):
    assert ai_infra_section.main(["--results-dir", str(tmp_path)]) == 1


def test_the_cli_reads_the_run_and_prints_the_section(tmp_path):
    d = tmp_path / "ai_infra"
    d.mkdir()
    (d / "endpoints.json").write_text(
        "\n".join(json.dumps(row(f"https://push.example/v1/{p}", 401, 151, f"/v1/{p}")) for p in ("a", "b", "c")),
        encoding="utf-8")
    assert ai_infra_section.main(["--results-dir", str(tmp_path)]) == 0
