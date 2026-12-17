#!/usr/bin/env python3
"""Did this stage read the file the scope step wrote?

THE DEFECT THIS EXISTS FOR

Run 50057082301, 2026-12-17. `url_collection` filtered its own surface and wrote `urls/all_in_scope.txt` -
27,902 URLs in, 27,652 out, 250 dropped. The next stage that fetches opened `urls/all.txt` (workflow line
2177), so the filtered file was written and read by nothing, and the run's record said
`javascript_analysis files=400 input_urls=27902`. The filter ran, its result reached a log line, and it had
no effect on the traffic. One request left the scope as a result: `js/files.txt` carries one URL on
`ifood.com.br`, the bare apex, which the authority does not list in scope.

WHY IT READS THE GUARD'S LEDGER AND NOT THE STAGE'S WORD

A check fed by the stage's own declaration cannot see the failure mode, because the failure mode is a stage
that declares one file and opens another. So the file is taken from `meta/stage_inputs.jsonl` - the row the
input guard wrote when the stage asked it whether its input was there - and compared to the scope step's
output. A stage with no row in that ledger does not pass either: a stage that never recorded what it opened
has told this check nothing.

  * the bytes the stage read must be the bytes the scope step wrote (a copy under another path is fine)
  * the count the guard measured must equal that file's row count
  * a scope file with no rows is `unmeasured`, not a pass: there was nothing to read

Exit 0 ok, 1 refused, 3 unmeasured. The sentence names both files and both counts in every case, so a
refusal can be read without the log.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

EXIT_OK = 0
EXIT_REFUSED = 1
EXIT_UNMEASURED = 3


def rows(path: Path) -> int:
    return sum(1 for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def last_check_row(ledger: Path, stage: str) -> dict | None:
    """The newest `check` row the guard wrote for this stage, or None."""
    if not ledger.is_file():
        return None
    row = None
    for line in ledger.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if rec.get("kind") == "check" and rec.get("stage") == stage:
            row = rec
    return row


URL_UNIT_MARKERS = ("url", "URL")


def looks_like_url_surface(rel: str, unit: str) -> bool:
    rel = (rel or "").lower()
    if rel.startswith("urls/") or "/urls/" in rel:
        return True
    return any(m in (unit or "") for m in URL_UNIT_MARKERS)


def check_all(results_dir: str, scope_file: str, ledger: str | None) -> dict:
    """Every guarded stage that reads a URL surface, against the file the scope step wrote."""
    rd = Path(results_dir)
    ledger_path = Path(ledger) if ledger else rd / "meta" / "stage_inputs.jsonl"
    scope_path = Path(scope_file)
    record: dict = {"scope_file": str(scope_path), "ledger": str(ledger_path),
                    "compared": [], "offenders": [], "unseen": [], "scope_rows": None}
    if not scope_path.is_file():
        record.update(verdict="unmeasured",
                      sentence="the scope step wrote no %s, so no stage's surface can be compared with it"
                               % scope_path)
        return record
    scope_rows = rows(scope_path)
    record["scope_rows"] = scope_rows
    if scope_rows == 0:
        record.update(verdict="unmeasured",
                      sentence="%s has no rows: every fetching stage read an empty in-scope surface" % scope_path)
        return record
    scope_sha = sha(scope_path)
    seen: dict[str, dict] = {}
    if ledger_path.is_file():
        for line in ledger_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("kind") == "check":
                seen[rec.get("stage")] = rec
    for stage, rec in sorted(seen.items()):
        rel = rec.get("input") or ""
        unit = rec.get("unit") or ""
        if not looks_like_url_surface(rel, unit):
            continue
        path = Path(rel) if Path(rel).is_absolute() else rd / rel
        if not path.is_file():
            record["unseen"].append("%s (recorded %s, not on disk)" % (stage, rel))
            continue
        if sha(path) == scope_sha:
            record["compared"].append(stage)
        else:
            record["offenders"].append("%s read %s (%d row(s))" % (stage, rel, rows(path)))
    if record["offenders"]:
        record.update(verdict="refused",
                      sentence=("%d stage(s) read a URL surface that is not the one the scope step wrote: %s"
                                % (len(record["offenders"]), "; ".join(record["offenders"]))))
    elif record["compared"]:
        record.update(verdict="ok",
                      sentence=("%d stage(s) read the file the scope step wrote (%s); %d URL-reading stage(s) "
                                "had no ledger row and are not covered by this check"
                                % (len(record["compared"]), ", ".join(record["compared"]),
                                   len(record["unseen"]))))
    else:
        record.update(verdict="unmeasured",
                      sentence=("no stage recorded reading a URL surface, so this check compared nothing "
                                "against %s" % scope_path))
    return record


def check(results_dir: str, stage: str, scope_file: str, ledger: str | None,
          declared_count: int | None) -> dict:
    rd = Path(results_dir)
    scope_path = Path(scope_file)
    ledger_path = Path(ledger) if ledger else rd / "meta" / "stage_inputs.jsonl"
    record: dict = {
        "stage": stage,
        "scope_file": str(scope_path),
        "ledger": str(ledger_path),
        "scope_rows": None,
        "read_file": None,
        "read_rows": None,
        "same_bytes": None,
    }

    if not scope_path.is_file():
        record.update(verdict="unmeasured",
                      sentence=("the scope step wrote no %s, so there was nothing for %s to read: this run "
                                "cannot say what surface it fetched" % (scope_path, stage)))
        return record

    scope_rows = rows(scope_path)
    record["scope_rows"] = scope_rows
    if scope_rows == 0:
        record.update(verdict="unmeasured",
                      sentence=("%s has no rows, so %s had nothing in-scope to read: an empty scope file is "
                                "not a pass" % (scope_path, stage)))
        return record

    row = last_check_row(ledger_path, stage)
    if row is None:
        record.update(verdict="refused",
                      sentence=("%s wrote no check row to %s, so this run cannot say which file it opened - a "
                                "stage that never recorded its input has not passed this check"
                                % (stage, ledger_path)))
        return record

    rel = row.get("input") or ""
    read_path = Path(rel)
    if not read_path.is_absolute():
        read_path = rd / rel
    if not read_path.is_file():
        record.update(verdict="refused", read_file=str(read_path),
                      sentence=("%s recorded reading %s, and that file does not exist now, so its surface "
                                "cannot be compared with %s" % (stage, read_path, scope_path)))
        return record

    read_rows = rows(read_path)
    same = sha(read_path) == sha(scope_path)
    declared = (row.get("inputs") or [{}])[0].get("count")
    if declared is None:
        declared = declared_count
    record.update(read_file=str(read_path), read_rows=read_rows, same_bytes=same,
                  declared_count=declared)

    if not same:
        record.update(verdict="refused",
                      sentence=("%s read %s (%d row(s)) and the scope step wrote %s (%d row(s)): the filtered "
                                "surface was written and this stage did not read it"
                                % (stage, read_path, read_rows, scope_path, scope_rows)))
        return record

    if declared is not None and int(declared) != scope_rows:
        record.update(verdict="refused",
                      sentence=("%s declared %s row(s) and %s holds %d: the count the run reports is not the "
                                "count it read" % (stage, declared, scope_path, scope_rows)))
        return record

    record.update(verdict="ok",
                  sentence=("%s read %s, the file the scope step wrote (%d row(s))"
                            % (stage, scope_path, scope_rows)))
    return record


def exit_code(record: dict) -> int:
    return {"ok": EXIT_OK, "refused": EXIT_REFUSED, "unmeasured": EXIT_UNMEASURED}.get(
        record.get("verdict"), EXIT_REFUSED)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--stage", default=None, help="the stage name the guard wrote to the ledger, e.g. js_analysis")
    ap.add_argument("--all-stages", action="store_true",
                    help="every guarded stage that reads a URL surface, in one pass over the ledger")
    ap.add_argument("--scope-file", required=True, help="the file the scope step wrote")
    ap.add_argument("--stage-inputs", default=None, help="default: <results-dir>/meta/stage_inputs.jsonl")
    ap.add_argument("--declared-count", type=int, default=None,
                    help="a count to compare when the ledger row carries none")
    ap.add_argument("--json-out", default=None)
    args = ap.parse_args(argv)

    if args.all_stages:
        record = check_all(args.results_dir, args.scope_file, args.stage_inputs)
    elif not args.stage:
        ap.error("--stage is required unless --all-stages is given")
    else:
        record = check(args.results_dir, args.stage, args.scope_file, args.stage_inputs, args.declared_count)
    print(record["sentence"])
    if args.json_out:
        p = Path(args.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return exit_code(record)


if __name__ == "__main__":
    raise SystemExit(main())
