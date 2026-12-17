"""A regeneration owns the table, not the prose above it.

On 2026-12-17 a run of stage_evidence.py deleted the hand-written paragraph that recorded the two wrong counts the
instrument produced before it was right. This pins the rule that replaced it: the preamble survives a regeneration.
"""
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts/stage_evidence.py"


def test_a_regeneration_keeps_the_prose_above_the_generated_heading(tmp_path):
    md = tmp_path / "STAGE-EVIDENCE.md"
    md.write_text("# hand-written preamble\n\nThis number was wrong twice before it was right.\n", encoding="utf-8")
    proc = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(REPO), "--md", str(md),
                           "--generated", "2026-12-17", "--json", str(tmp_path / "out.json")],
                          capture_output=True, text=True, cwd=str(REPO))
    assert proc.returncode in (0, 1), proc.stdout + proc.stderr  # 1 only if a declared output is unnamed
    text = md.read_text(encoding="utf-8")
    assert text.startswith("# hand-written preamble")
    assert "wrong twice" in text
    assert "# Stage evidence, 2026-12-17" in text
    assert text.count("# Stage evidence,") == 1
