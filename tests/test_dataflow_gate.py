"""D-19: the gap table is read by a gate, and a new silent gap refuses.

`docs/DATAFLOW_GRAPH.json` names every file a step writes that nothing reads, every file a step reads that nothing
writes, and every step that reads a file before the step that writes it. Until this gate existed nothing read the
table: `build_dataflow.py --check` refuses while any gap exists, which was true on the day it was written and stayed
true, so it could never be green and was never run.
"""
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
GATE = REPO / "scripts" / "dataflow_gate.py"


def test_the_gate_reads_the_gap_table_and_passes_on_the_tree():
    proc = subprocess.run([sys.executable, str(GATE), "--check"], cwd=str(REPO), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "gap(s) found" in proc.stdout, "the gate does not say what it read"
    assert "accepted in the baseline" in proc.stdout, "the gate does not say what it accepted"


def test_the_gate_can_refuse():
    proc = subprocess.run([sys.executable, str(GATE), "--prove"], cwd=str(REPO), capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "9/9 cases hold" in proc.stdout, proc.stdout
