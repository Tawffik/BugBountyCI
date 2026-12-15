"""The recon stage must run the tools, refuse out-of-scope hosts, and say what it did not cover.

The owner asked whether our own automation is supposed to do the recon and produce everything expected
of it. The answer was no: the recon was hand work in a sandbox and five chain stages produced nothing.
These tests pin the four properties that make the replacement a stage rather than a description of one:

  * a host the programme's own record excludes is refused before any request, and the refusal is written;
  * a missing tool stops the run and names itself, rather than producing a smaller answer;
  * a source that fails is recorded as failed with its exit code, not as a zero;
  * a source that cannot be searched says so with the reason, instead of being silently absent.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "recon_stage.py"

STUBS = {
    "subfinder": "printf 'good.example\\nbad.example\\n'",
    "amass": "printf 'good.example\\n'",
    "chaos": "printf 'good.example\\n'",
    "gau": "printf 'https://good.example/a?id=1\\nhttps://bad.example/b\\n'",
    "waybackurls": "printf 'https://good.example/c\\n'",
    "katana": "printf 'https://good.example/d?x=2\\n'",
    "dnsx": "printf 'good.example [1.2.3.4]\\n'",
    "httpx": "printf '{\"host\":\"good.example\",\"status_code\":200,\"content_type\":\"text/html\",\"title\":\"ok\"}\\n'",
}

SCOPE = """hosts:
  - host: good.example
    program: demo
    in_scope: true
    rules_read: true
    source: https://example/programme
    as_of: 2026-12-15
    rate_limit_rps: 2
  - host: bad.example
    program: demo
    in_scope: false
    rules_read: true
    source: https://example/programme
    as_of: 2026-12-15
"""


def build(tmp_path, overrides=None, omit=()):
    bindir = tmp_path / "bin"
    scopedir = tmp_path / "scope"
    bindir.mkdir()
    scopedir.mkdir()
    (scopedir / "published_scope.yaml").write_text(SCOPE)
    stubs = dict(STUBS, **(overrides or {}))
    for name, body in stubs.items():
        if name in omit:
            continue
        p = bindir / name
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(0o755)
    return bindir, scopedir


def run(tmp_path, bindir, scopedir, out="out", extra=(), stub_path_only=False):
    path = str(bindir) if stub_path_only else str(bindir) + os.pathsep + os.environ.get("PATH", "")
    env = dict(os.environ, PATH=path, BB_SCOPE_DATA=str(scopedir), CHAOS_KEY="stub")
    cmd = [sys.executable, str(SCRIPT), "--domain", "example", "--out", str(tmp_path / out),
           "--date", "2026-12-15", *extra]
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def test_out_of_scope_host_is_refused_before_any_request(tmp_path):
    bindir, scopedir = build(tmp_path)
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 0, r.stdout + r.stderr
    live = (tmp_path / "out" / "S2-live-2026-12-15.tsv").read_text()
    assert "bad.example" not in live
    assert "good.example\tlive" in live
    endpoints = (tmp_path / "out" / "S3-endpoints-2026-12-15.tsv").read_text()
    assert "bad.example" not in endpoints
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    refused = {x["host"] for x in cov["refusals"]}
    assert "bad.example" in refused
    reason = [x["reason"] for x in cov["refusals"] if x["host"] == "bad.example"][0]
    assert "excluded by the programme's own list" in reason and "2026-12-15" in reason
    assert all(x["sent"] == 0 for x in cov["refusals"])


def test_the_three_artefacts_are_named_for_the_stage_that_wrote_them(tmp_path):
    bindir, scopedir = build(tmp_path)
    assert run(tmp_path, bindir, scopedir).returncode == 0
    names = sorted(p.name for p in (tmp_path / "out").iterdir())
    assert "S2-hosts-2026-12-15.tsv" in names
    assert "S2-live-2026-12-15.tsv" in names
    assert "S3-endpoints-2026-12-15.tsv" in names
    assert "COVERAGE-2026-12-15.json" in names
    hosts = (tmp_path / "out" / "S2-hosts-2026-12-15.tsv").read_text().splitlines()
    assert hosts[0].split("\t") == ["host", "source", "scope"]
    assert any(line.startswith("good.example\t") and "subfinder" in line for line in hosts[1:])
    eps = (tmp_path / "out" / "S3-endpoints-2026-12-15.tsv").read_text().splitlines()
    assert eps[0].split("\t") == ["endpoint", "takes", "returns", "source", "bundle_sha256", "bundle_date"]
    assert any("id=1" in line and "id" in line.split("\t")[1] for line in eps[1:])


def test_a_missing_tool_stops_the_run_and_names_itself(tmp_path):
    bindir, scopedir = build(tmp_path, omit=("httpx",))
    # PATH is the stub directory alone, so a real httpx on the host cannot stand in for the missing one.
    r = run(tmp_path, bindir, scopedir, stub_path_only=True)
    assert r.returncode == 2
    assert "httpx" in (r.stdout + r.stderr)
    assert not (tmp_path / "out" / "S2-live-2026-12-15.tsv").exists()


def test_a_failing_source_is_recorded_as_failed_not_as_zero(tmp_path):
    bindir, scopedir = build(tmp_path, overrides={"gau": "echo 'gau: boom' >&2\nexit 3"})
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 1
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    gau = [s for s in cov["sources"] if s["source"] == "gau"][0]
    assert gau["status"] == "failed"
    assert gau["exit"] == 3
    assert "boom" in gau["stderr"]
    assert json.loads(r.stdout.strip().splitlines()[-1])["status"] == "error"


def test_a_source_that_cannot_be_searched_says_why(tmp_path):
    bindir, scopedir = build(tmp_path)
    env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", ""),
               BB_SCOPE_DATA=str(scopedir))
    env.pop("CHAOS_KEY", None)
    cmd = [sys.executable, str(SCRIPT), "--domain", "example", "--out", str(tmp_path / "out"),
           "--date", "2026-12-15"]
    assert subprocess.run(cmd, capture_output=True, text=True, env=env).returncode == 0
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    skipped = {x["source"]: x["reason"] for x in cov["not_searched"]}
    assert "chaos" in skipped and "CHAOS_KEY" in skipped["chaos"]


def test_nothing_in_scope_means_nothing_probed_and_the_record_says_so(tmp_path):
    bindir, scopedir = build(tmp_path)
    (scopedir / "published_scope.yaml").write_text(
        "hosts:\n  - host: bad.example\n    program: demo\n    in_scope: false\n"
        "    rules_read: true\n    source: https://example/programme\n    as_of: 2026-12-15\n")
    assert run(tmp_path, bindir, scopedir).returncode == 0
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    assert any("no host passed the scope check" in x["reason"] for x in cov["not_searched"])
    live = (tmp_path / "out" / "S2-live-2026-12-15.tsv").read_text().splitlines()
    assert live == ["host\tverdict\ttechnique\tstatus\tdetail"]


def test_no_scope_authority_is_a_hard_stop(tmp_path):
    bindir, scopedir = build(tmp_path)
    env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", ""), CHAOS_KEY="stub")
    env.pop("BB_SCOPE_DATA", None)
    r = subprocess.run([sys.executable, str(SCRIPT), "--domain", "example", "--out", str(tmp_path / "out")],
                       capture_output=True, text=True, env=env)
    assert r.returncode != 0
    assert "BB_SCOPE_DATA" in (r.stdout + r.stderr)


def test_a_host_matching_an_exclusion_pattern_is_refused_by_name(tmp_path):
    """Uber's list carries `*.scaledsolutions*.uber.com`: a pattern, not a host, and it has to bind."""
    bindir, scopedir = build(tmp_path, overrides={"subfinder": "printf 'good.example\\nx.scaledsolutions-eu.uber.com\\n'"})
    (scopedir / "published_scope.yaml").write_text(
        "hosts:\n"
        "  - host: good.example\n    program: demo\n    in_scope: true\n    rules_read: true\n"
        "    source: https://example/programme\n    as_of: 2026-12-15\n"
        "  - host: '*.scaledsolutions*.uber.com'\n    program: demo\n    in_scope: false\n"
        "    rules_read: true\n    source: https://example/programme\n    as_of: 2026-12-15\n")
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 0, r.stdout + r.stderr
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    ref = [x for x in cov["refusals"] if x["host"] == "x.scaledsolutions-eu.uber.com"]
    assert ref, "the exclusion pattern did not bind"
    assert "excluded by the programme's own list" in ref[0]["reason"]
    assert ref[0]["kind"] == "excluded"
    assert ref[0]["sent"] == 0


def test_a_client_bundle_is_read_hashed_dated_and_its_paths_become_rows(tmp_path):
    bindir, scopedir = build(tmp_path, overrides={
        "katana": "printf 'https://good.example/static/app.js\\n'",
        "curl": "printf 'var a=\"/api/v3/media?public_id=7\";var b=\"https://bad.example/x\";'",
    })
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 0, r.stdout + r.stderr
    eps = (tmp_path / "out" / "S3-endpoints-2026-12-15.tsv").read_text().splitlines()
    client = [l for l in eps if "\tclient code\t" in l]
    assert client, "no row came from the client bundle"
    row = [l for l in client if "/api/v3/media" in l][0].split("\t")
    assert row[1] == "public_id"
    assert len(row[4]) == 16 and row[5] == "2026-12-15"
    assert not any("bad.example" in l for l in eps)
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    assert cov["bundles"] and len(cov["bundles"][0]["sha256"]) == 64
    assert cov["bundles"][0]["read_on"] == "2026-12-15"


def test_unnamed_refusals_are_visible_in_the_coverage_page(tmp_path):
    """A host refused for not being named has to be readable at a glance, not only as a table row."""
    bindir, scopedir = build(tmp_path, overrides={"subfinder": "printf 'good.example\\nstranger.example\\n'"})
    assert run(tmp_path, bindir, scopedir).returncode == 0
    md = (tmp_path / "out" / "COVERAGE-2026-12-15.md").read_text()
    assert "refused because the programme's published scope does not name them" in md
    assert "stranger.example" in md
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    kinds = {x["host"]: x["kind"] for x in cov["refusals"]}
    assert kinds.get("stranger.example") == "unnamed"


def test_the_scope_records_are_provisioned_from_secrets_before_scope_verification():
    """Data, not source: the authority and the published scope arrive as secrets and are decoded outside the tree."""
    import yaml
    wf = yaml.safe_load((REPO / ".github" / "workflows" / "zero-track-hunter.yml").read_text())
    steps = wf["jobs"]["full_scan"]["steps"]
    ids = [s.get("id") for s in steps]
    prov = steps[ids.index("s_provision_scope")]
    verify = steps[ids.index("s_verify_target_is_in_authorized_scope")]
    assert ids.index("s_provision_scope") < ids.index("s_verify_target_is_in_authorized_scope")
    body = prov["run"]
    assert "BB_SCOPE_AUTHORITY_B64" in body and "base64 -d" in body
    assert "authoritative_scope.yaml" in body and "published_scope.yaml" in body
    assert "grep -q '^programs:'" in body and "grep -q '^hosts:'" in body
    assert "BB_SCOPE_DATA=$BB_SCOPE_DATA" in body, "the data directory has to be set for later steps"
    # a lab run needs no authority, and must not be made to fail on one
    assert prov.get("if") == "${{ env.BBCI_LAB_MODE != 'true' }}"


def test_the_recon_step_refuses_to_run_without_a_provisioned_scope():
    import yaml
    wf = yaml.safe_load((REPO / ".github" / "workflows" / "zero-track-hunter.yml").read_text())
    step = next(s for s in wf["jobs"]["full_scan"]["steps"] if s.get("id") == "s_recon_stage")
    body = step["run"]
    assert step.get("if") == "${{ env.BB_RECON_STAGE == 'true' }}"
    guard = body.index("no published scope record")
    assert guard < body.index("recon_stage.py --check-tools")


def test_an_optional_tool_missing_does_not_stop_the_run_but_is_recorded(tmp_path):
    """chaos, amass and waybackurls are not installed. Their absence is a coverage line, not a dead run."""
    bindir, scopedir = build(tmp_path, overrides={"curl": "printf ''"}, omit=("amass",))
    r = run(tmp_path, bindir, scopedir, stub_path_only=True)
    assert r.returncode == 0, r.stdout + r.stderr
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    skipped = {x["source"]: x["reason"] for x in cov["not_searched"]}
    assert "amass" in skipped and "optional tool" in skipped["amass"]
    sets = {t["tool"]: t["set"] for t in cov["tools"]}
    assert sets["amass"] == "optional" and sets["subfinder"] == "required"
    assert any(s["source"] == "subfinder" and s["count"] for s in cov["sources"])


def test_a_required_tool_missing_is_a_hard_stop_naming_the_set(tmp_path):
    bindir, scopedir = build(tmp_path, omit=("gau",))
    r = run(tmp_path, bindir, scopedir, stub_path_only=True)
    assert r.returncode == 2
    assert "missing required tools" in r.stdout and "gau" in r.stdout


def test_a_path_scoped_exclusion_refuses_the_path_not_the_host(tmp_path):
    """TikTok's CSV excludes one URL (developers.tiktok.com/minis/) on an otherwise in-scope host."""
    bindir, scopedir = build(tmp_path, overrides={
        "gau": "printf 'https://good.example/private/x\\nhttps://good.example/open\\n'",
    })
    (scopedir / "published_scope.yaml").write_text(
        "hosts:\n"
        "  - host: good.example\n    program: demo\n    in_scope: true\n    rules_read: true\n"
        "    source: https://example/programme\n    as_of: 2026-12-15\n"
        "  - host: good.example\n    path_prefix: /private/\n    program: demo\n    in_scope: false\n"
        "    rules_read: true\n    source: https://example/programme\n    as_of: 2026-12-15\n")
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "good.example\tlive" in (tmp_path / "out" / "S2-live-2026-12-15.tsv").read_text()
    eps = (tmp_path / "out" / "S3-endpoints-2026-12-15.tsv").read_text()
    assert "/open" in eps
    assert "/private/x" not in eps, "the excluded path reached the inventory"
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    assert any("path /private/" in x["reason"] for x in cov["refusals"])


def test_a_tool_killed_at_its_cap_is_aborted_not_failed(tmp_path):
    """A kill at the cap is its own word: the artefacts stand and the run does not read as clean."""
    bindir, scopedir = build(tmp_path, overrides={"gau": "sleep 5"})
    r = run(tmp_path, bindir, scopedir, extra=("--tool-timeout", "1"))
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    gau = [s for s in cov["sources"] if s["source"] == "gau"][0]
    assert gau["status"] == "aborted" and gau["exit"] == 124, gau
    assert "aborted_at_cap=1" in r.stdout
    assert r.returncode == 0, "an aborted source must not fail a stage that still wrote its artefacts"


def test_an_httpx_answer_keyed_by_url_still_counts_as_live(tmp_path):
    """httpx keys its JSON by the URL it was given, not the bare host.

    On 2026-12-15 two real runs recorded every resolved host as "resolved, no HTTP answer" while httpx itself
    had answered 20 (doctolib) and 41 (tiktok) of them: the parser looked the bare host up in a dict keyed by
    `https://host/`, missed, and the stage failed the run for having no live host. The stage now normalises the
    key, and when a prober answers and matches nothing it records that as a parser defect instead of a zero.
    """
    bindir, scopedir = build(tmp_path, overrides={
        "httpx": "printf '{\"input\":\"https://good.example/\",\"status_code\":200,"
                 "\"content_type\":\"text/html\",\"title\":\"ok\"}\\n'",
    })
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 0, r.stdout + r.stderr
    live = (tmp_path / "out" / "S2-live-2026-12-15.tsv").read_text()
    assert "good.example\tlive\thttpx\t200" in live, live
    assert "no HTTP answer" not in live, live


def test_a_prober_that_matches_nothing_is_recorded_as_a_parser_defect(tmp_path):
    bindir, scopedir = build(tmp_path, overrides={
        "httpx": "printf '{\"input\":\"https://something-else.example/\",\"status_code\":200}\\n'",
    })
    r = run(tmp_path, bindir, scopedir)
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    httpx = [s for s in cov["sources"] if s["source"] == "httpx"][0]
    assert httpx["status"] == "unmatched", httpx
    assert httpx["matched"] == 0
    assert any("parser defect" in n for n in cov["notes"]), cov["notes"]
    assert "resolved, no HTTP answer" in (tmp_path / "out" / "S2-live-2026-12-15.tsv").read_text()


def test_an_empty_source_degrades_the_run_without_erasing_it(tmp_path):
    """Both archive sources returning nothing killed run 49645843257 at the recon stage.

    The stage had already found 107 hosts and 64 live services; it exited 1 on `empty` and 76 steps were
    skipped, so the pipeline reported nothing about a target it had measured. `empty` is the estate's word
    for "ran correctly, the target has nothing here", so it is recorded and counted, not fatal. `failed`
    still stops the run - that is pinned by the test above.
    """
    bindir, scopedir = build(tmp_path, overrides={"gau": "exit 0", "waybackurls": "exit 0"})
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 0, r.stdout + r.stderr
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    empties = {s["source"] for s in cov["sources"] if s["status"] == "empty"}
    assert {"gau", "waybackurls"} <= empties, cov["sources"]
    verdict = json.loads(r.stdout.strip().splitlines()[-1])
    assert verdict["status"] == "degraded", verdict
    assert "empty_sources=2" in verdict["detail"], verdict
    # and the live surface is still there
    assert "good.example\tlive" in (tmp_path / "out" / "S2-live-2026-12-15.tsv").read_text()


def test_a_host_that_answers_a_second_lookup_is_not_recorded_as_dead(tmp_path):
    """A host asked once is not a host that refused.

    On 2026-12-15 run 49645843257 recorded 36 in-scope hosts as `refused`: 31 with no resolution and 5 that
    resolved without an HTTP answer. Five of the 36 resolved on a plain lookup ninety minutes later. The stage
    now asks a second time before it says dead, and keeps the answer apart from a scope refusal.
    """
    marker = Path("/tmp/pytest-recon-second-lookup.marker")
    marker.unlink(missing_ok=True)
    bindir, scopedir = build(tmp_path, overrides={
        # -version is the tool-report probe, not a lookup: it must not consume the first answer.
        "dnsx": (f'case "$1" in -version) exit 0;; esac; f={marker}; '
                 'if [ -f "$f" ]; then printf "good.example [1.2.3.4]\\n"; else : > "$f"; fi'),
        "httpx": "exit 0",
    })
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 0, r.stdout + r.stderr
    live = (tmp_path / "out" / "S2-live-2026-12-15.tsv").read_text()
    assert "good.example\tno_answer\tdnsx (second lookup)" in live, live
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    assert cov["probe"]["resolved_on_second_lookup"] == ["good.example"], cov["probe"]
    assert cov["probe"]["dead"] == 0, cov["probe"]
    verdict = json.loads(r.stdout.strip().splitlines()[-1])
    assert "no_answer=1" in verdict["detail"] and "dead=0" in verdict["detail"], verdict


def test_a_dead_host_is_not_written_as_a_refusal(tmp_path):
    """`refused` belongs to the programme's deny list. A name that does not resolve is `dead`."""
    bindir, scopedir = build(tmp_path, overrides={"dnsx": "exit 0", "httpx": "exit 0"})
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 0, r.stdout + r.stderr
    live = (tmp_path / "out" / "S2-live-2026-12-15.tsv").read_text()
    assert "good.example\tdead" in live, live
    assert "\trefused\t" not in live, live
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    assert [r["host"] for r in cov["refusals"]] == ["bad.example"], cov["refusals"]
    assert all(r["kind"] == "excluded" for r in cov["refusals"]), cov["refusals"]
    assert cov["probe"]["dead"] == 1 and cov["probe"]["live"] == 0, cov["probe"]
    verdict = json.loads(r.stdout.strip().splitlines()[-1])
    assert "dead=1" in verdict["detail"], verdict


def test_a_prober_row_naming_no_probed_host_is_listed_not_dropped(tmp_path):
    """85 rows printed, 64 attributed, 21 dropped in silence on doctolib. The 21 now have a line."""
    bindir, scopedir = build(tmp_path, overrides={
        "httpx": ("printf '{\"host\":\"good.example\",\"status_code\":200,\"content_type\":\"text/html\"}\\n';\n"
                  "printf '{\"host\":\"phantom.example\",\"status_code\":200,\"content_type\":\"text/html\"}\\n'"),
    })
    r = run(tmp_path, bindir, scopedir)
    assert r.returncode == 0, r.stdout + r.stderr
    cov = json.loads((tmp_path / "out" / "COVERAGE-2026-12-15.json").read_text())
    assert cov["probe"]["prober_rows"] == 2, cov["probe"]
    assert cov["probe"]["live"] == 1, cov["probe"]
    assert cov["probe"]["prober_unattributed"] == ["phantom.example"], cov["probe"]
    assert any("phantom.example" in n for n in cov["notes"]), cov["notes"]
    httpx = [s for s in cov["sources"] if s["source"] == "httpx"][0]
    assert httpx["unattributed"] == 1 and httpx["matched"] == 1, httpx
    verdict = json.loads(r.stdout.strip().splitlines()[-1])
    assert "unattributed=1" in verdict["detail"], verdict
