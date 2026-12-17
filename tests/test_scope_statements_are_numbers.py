"""A number in the run's record has to survive the trip, and has to be about the thing it names.

Run 50057082301, 2026-12-17, two defects in the scope statements and one in what a fetcher read:

* `provision_scope` printed `published_rows=0` with a stray `0` on the next line. `grep -c` prints "0" and
  exits 1 when nothing matches, so `|| echo 0` fires too and the value is "0\\n0". And the pattern was stale:
  published_scope.yaml is generated as `hosts:` with `- host:` rows, so '^  - asset:' could never match it.
  Two defects in one number, which is why nobody could read it.
* `scope_use_check` printf'd that "0\\n0" straight into a JSON string, so the phase file was malformed and the
  gate said so - correctly.
* `javascript_analysis` opened `urls/all.txt` while the scope filter wrote `urls/all_in_scope.txt`, so the
  filter had no effect on the traffic and one out-of-scope fetch went out.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
WORKFLOW = REPO / ".github" / "workflows" / "zero-track-hunter.yml"
sys.path.insert(0, str(REPO / "scripts"))


def text() -> str:
    return WORKFLOW.read_text(encoding="utf-8")


def step_block(name_fragment: str) -> str:
    lines = text().splitlines()
    start = next(i for i, l in enumerate(lines)
                 if re.match(r"^      - name: ", l) and name_fragment in l)
    end = next(i for i in range(start + 1, len(lines)) if re.match(r"^      - name: ", lines[i]))
    return "\n".join(lines[start:end])


def test_no_scope_statement_uses_the_double_zero_idiom():
    for fragment in ("Verify Target Is In Authorized Scope", "Scope membership re-check",
                     "URL Collection"):
        block = step_block(fragment)
        bad = [l for l in block.splitlines()
               if "|| echo 0" in l and "grep -c" in l and not l.strip().startswith("#")]
        assert not bad, "%s still carries the double-zero idiom:\n%s" % (fragment, "\n".join(bad))


def test_published_rows_counts_the_shape_the_generator_actually_writes(tmp_path):
    import published_scope_from_authority as gen
    rows = [{"host": "www.ifood.com.br", "program": "ifood", "in_scope": True,
             "source": "https://hackerone.com/ifood/policy_scopes", "as_of": "2026-12-16", "rules_read": True},
            {"host": "api.ifood.com.br", "program": "ifood", "in_scope": False,
             "source": "https://hackerone.com/ifood/policy_scopes", "as_of": "2026-12-16", "rules_read": True}]
    f = tmp_path / "published_scope.yaml"
    f.write_text(yaml.safe_dump({"hosts": rows}, sort_keys=False, allow_unicode=True, width=100))

    def count(pattern):
        return subprocess.run(["grep", "-c", pattern, str(f)], capture_output=True, text=True)

    assert count("^  - asset:").stdout.strip() == "0", "the old pattern matches nothing, which is the defect"
    total = count("^- host:")
    in_scope = count("^  in_scope: true")
    assert total.stdout.strip() == "2", total
    assert in_scope.stdout.strip() == "1", in_scope
    # and the workflow uses those two patterns
    block = step_block("Verify Target Is In Authorized Scope")
    assert "grep -c '^- host:'" in block or "grep -c '^- host:'" in text()
    assert "published_in_scope" in text()


def test_the_scope_use_check_writer_is_json_dumps_and_survives_a_two_line_value():
    block = step_block("Scope membership re-check")
    assert "printf '{\"phase\":\"scope_use_check\"" not in block, "the phase file is printf'd again"
    writer = [l for l in block.splitlines() if "json.dumps" in l and "scope_use_check" in l]
    assert writer, block


def test_the_recheck_states_what_it_examined_and_refuses_when_it_examined_nothing():
    block = step_block("Scope membership re-check")
    assert "subdomains_dropped=" in block, block
    assert 'if [ "${BEFORE:-0}" -eq 0 ]' in block, block
    assert "examined nothing" in block, block


def test_the_fetching_stage_reads_the_file_the_scope_step_wrote():
    block = step_block("JavaScript Analysis")
    assert 'INPUT="$RD/urls/all_in_scope.txt"' in block, block
    assert "scope_input_check.py" in block, block
    # and the collected surface survives only as the lab-mode path
    assert 'INPUT="$RD/urls/all.txt"' in block, block
    lab = [l for l in block.splitlines() if "BBCI_LAB_MODE" in l]
    assert lab, "the all.txt fallback is not guarded by lab mode"
