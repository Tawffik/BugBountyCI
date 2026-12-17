#!/usr/bin/env python3
"""Write the record of a refused run, so a refusal survives the run.

The step this replaces built `scope-verdict.json` with `printf` and pasted the scope phase's `detail` into it raw.
A detail carrying a double quote - which the phase machinery does produce, since details are prose - wrote a file
that no reader could parse, and that file is the only thing a refused run leaves behind. It is the record whose
whole purpose is to be readable after the run is gone.

    python3 scripts/write_refusal_record.py --phase-file results/<ts>/meta/phases/scope_verify.json \
        --programme <name> --target <domain> --out-dir agent-handoff/<domain> --run-id <id>
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def verdict(phase_file: Path) -> str:
    """The scope step's own words. A missing or unreadable phase file is said out loud, not left blank."""
    try:
        d = json.loads(Path(phase_file).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "refused :: the scope step did not pass and left no readable phase record"
    status = str(d.get("status") or "")
    detail = str(d.get("detail") or "")
    return f"{status} :: {detail}".strip()


def write(phase_file: Path, programme: str, target: str, out_dir: Path, run_id: str = "") -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    record = {
        "verdict": "refused",
        "reason": verdict(phase_file),
        "programme": programme,
        "target": target,
        "authorised": False,
        "run_id": run_id,
        "written_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    (out_dir / "scope-verdict.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n",
                                                encoding="utf-8")
    (out_dir / "REFUSED.md").write_text(
        "# No handoff: this run was not authorised\n\n"
        f"Target: `{target}`  Programme: `{programme}`  Run: {run_id or 'unstated'}\n\n"
        "The scope step did not pass, so nothing in this artifact is work done on the target.\n\n"
        f"Why: {record['reason']}\n", encoding="utf-8")
    return record


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase-file", required=True)
    ap.add_argument("--programme", default="")
    ap.add_argument("--target", default="")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--run-id", default="")
    a = ap.parse_args()
    rec = write(Path(a.phase_file), a.programme, a.target, Path(a.out_dir), a.run_id)
    print(f"refusal_record written={a.out_dir}/scope-verdict.json verdict={rec['verdict']} "
          f"reason_chars={len(rec['reason'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
