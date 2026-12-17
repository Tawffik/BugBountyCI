#!/usr/bin/env python3
"""Run a scanner over a feed in chunks, under a wall-clock budget, and say what it covered.

THE DEFECT THIS EXISTS FOR

Run 50057082301, 2026-12-17: the "Late fed scanners" step sat on dalfox for 28 minutes. Nothing inside
the stage bounded it - scripts/run_late_fed_scanners.sh says so in its own header, "stop conditions =
empty feed or tool finished list (not arbitrary mid-list kill)" - so the only bound was the step's
`timeout-minutes: 40`. A kill there takes the whole stage: no stage result, no phase statement, and a
run that reddens at the Phase Failure Gate for a reason that is not about the target.

THE TRAP, AND WHY THIS IS NOT JUST A `timeout` WRAPPER

A budget alone is the same defect in a new place. A tool stopped at 12 minutes has not scanned the
feed, and `timeout` reports that as exit 124, which the stage's four-state vocabulary reads as `error`
- a tool that broke. It did not break. It ran out of the time the run gave it.

So the run is chunked, and the chunk is the unit of coverage: a chunk either finished or it did not,
and the count of finished chunks is a fact rather than an estimate. That is what lets the sentence
carry both numbers -

    cut short at 12.0 minutes over 240 of 4000 feed URLs

- and it is why the fraction is never derived from the size of the findings file: a scanner that reads
  400 URLs and finds nothing writes the same empty file as one that read 40.

WHAT IT DOES NOT DO

It does not retry a killed chunk, and it does not count a killed chunk's partial output as coverage.
A chunk that was interrupted mid-run produced findings for an unknown share of its URLs, and that is
not a number this driver is willing to print.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EXIT_COMPLETE = 0
EXIT_ERROR = 2
EXIT_NO_FEED = 3
EXIT_CUT_SHORT = 4

CHUNK_TOKEN = "{chunk}"
OUT_TOKEN = "{out}"


def read_feed(path: Path) -> list[str]:
    if not path.is_file():
        return []
    return [line.strip() for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
            if line.strip()]


def substitute(tokens: list[str], chunk: str, out: str) -> list[str]:
    return [t.replace(CHUNK_TOKEN, chunk).replace(OUT_TOKEN, out) for t in tokens]


def kv_quote(value: object) -> str:
    """A shell-sourceable single-quoted value. Nothing here is ever evaluated as code."""
    return "'" + str(value).replace("'", "'\\''") + "'"


def write_kv(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "STATE=%s" % kv_quote(payload["state"]),
        "ELAPSED_MS=%d" % payload["elapsed_ms"],
        "URLS_DONE=%d" % payload["urls_done"],
        "URLS_TOTAL=%d" % payload["urls_total"],
        "CHUNKS_DONE=%d" % payload["chunks_done"],
        "TOOL_EXIT=%d" % payload["tool_exit"],
        "MESSAGE=%s" % kv_quote(payload["message"]),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def record_timeout(tsv: Path | None, label: str, budget: int, elapsed_s: float, rc: int, cmd: list[str]) -> None:
    """One row in the same ledger bb_timeout writes, so the gate's ABORTED count includes this."""
    if tsv is None:
        return
    tsv.parent.mkdir(parents=True, exist_ok=True)
    with tsv.open("a", encoding="utf-8") as fh:
        fh.write("%s\t%s\t%s\t%s\t%s\t%s\n" % (
            label, budget, int(elapsed_s), rc, "ABORTED", " ".join(cmd)[:120]))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--feed", required=True, help="one URL per line")
    ap.add_argument("--out", required=True, help="the merged output of every chunk that finished")
    ap.add_argument("--label", required=True, help="the tool's name, as the phase record knows it")
    ap.add_argument("--budget-seconds", type=float, required=True,
                    help="wall clock for the whole stage; a chunk that would run past it is killed")
    ap.add_argument("--chunk-size", type=int, default=100, help="feed lines per invocation")
    ap.add_argument("--feed-on-stdin", action="store_true",
                    help="pipe the chunk into the tool instead of passing {chunk} (corsy ignores -i on a pipe)")
    ap.add_argument("--transform", default=None,
                    help="command run on each chunk's raw output; its stdout is what gets merged. {out} is the chunk's file")
    ap.add_argument("--log", default=None, help="append every invocation's stdout and stderr here")
    ap.add_argument("--json-out", default=None)
    ap.add_argument("--kv-file", default=None, help="KEY=value lines for the calling shell")
    ap.add_argument("--timeouts-tsv", default=None, help="append ABORTED rows where bb_timeout writes them")
    ap.add_argument("cmd", nargs=argparse.REMAINDER,
                    help="the tool, after `--`, with {chunk} and {out} where its paths go")
    args = ap.parse_args(argv)

    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("budgeted_feed_run: no command given after --", file=sys.stderr)
        return EXIT_ERROR

    feed_path = Path(args.feed)
    out_path = Path(args.out)
    urls = read_feed(feed_path)
    total = len(urls)
    started = time.monotonic()

    def finish(state: str, urls_done: int, chunks_done: int, tool_exit: int, message: str, code: int) -> int:
        elapsed_ms = int((time.monotonic() - started) * 1000)
        payload = {
            "label": args.label,
            "state": state,
            "minutes": round(elapsed_ms / 60000.0, 1),
            "elapsed_ms": elapsed_ms,
            "urls_done": urls_done,
            "urls_total": total,
            "chunks_done": chunks_done,
            "tool_exit": tool_exit,
            "message": message,
        }
        if args.json_out:
            p = Path(args.json_out)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
        if args.kv_file:
            write_kv(Path(args.kv_file), payload)
        print(json.dumps(payload, sort_keys=True))
        return code

    if total == 0:
        # The caller guards its feed before it gets here; this is the backstop, and it is not a run.
        return finish("no_feed", 0, 0, 0, "no feed to run over: %s is empty or absent" % feed_path, EXIT_NO_FEED)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("", encoding="utf-8")
    log = open(args.log, "a", encoding="utf-8") if args.log else None
    chunk_size = max(1, args.chunk_size)
    chunks = [urls[i:i + chunk_size] for i in range(0, total, chunk_size)]
    urls_done = 0
    chunks_done = 0
    tool_exit = 0

    with tempfile.TemporaryDirectory(prefix="feedrun-") as tmp:
        tmpdir = Path(tmp)
        for index, chunk_urls in enumerate(chunks):
            chunk_file = tmpdir / ("chunk-%04d.txt" % index)
            chunk_file.write_text("\n".join(chunk_urls) + "\n", encoding="utf-8")
            chunk_out = tmpdir / ("chunk-%04d.out" % index)
            chunk_out.write_text("", encoding="utf-8")

            remaining = args.budget_seconds - (time.monotonic() - started)
            if remaining <= 0:
                elapsed = time.monotonic() - started
                record_timeout(Path(args.timeouts_tsv) if args.timeouts_tsv else None, args.label,
                               int(args.budget_seconds), elapsed, 124, cmd)
                return finish("cut_short", urls_done, chunks_done, 124,
                              "cut short at %.1f minutes over %d of %d feed URLs"
                              % (elapsed / 60.0, urls_done, total), EXIT_CUT_SHORT)

            run_argv = substitute(cmd, str(chunk_file), str(chunk_out))
            stdin_handle = open(chunk_file, "rb") if args.feed_on_stdin else subprocess.DEVNULL
            try:
                proc = subprocess.run(run_argv, stdin=stdin_handle,
                                      stdout=log or subprocess.DEVNULL, stderr=log or subprocess.DEVNULL,
                                      timeout=remaining, start_new_session=True)
                rc = proc.returncode
            except subprocess.TimeoutExpired as exc:
                # The chunk did not finish, so its output covers an unknown share of its URLs and is
                # not merged. What it did write stays in the log for a reader who wants to see it.
                elapsed = time.monotonic() - started
                record_timeout(Path(args.timeouts_tsv) if args.timeouts_tsv else None, args.label,
                               int(args.budget_seconds), elapsed, 124, run_argv)
                if log:
                    log.write("\n[budgeted_feed_run] chunk %d killed at the %.0fs budget (%s)\n"
                              % (index, args.budget_seconds, exc))
                return finish("cut_short", urls_done, chunks_done, 124,
                              "cut short at %.1f minutes over %d of %d feed URLs"
                              % (elapsed / 60.0, urls_done, total), EXIT_CUT_SHORT)
            finally:
                if args.feed_on_stdin and stdin_handle is not subprocess.DEVNULL:
                    stdin_handle.close()

            if rc != 0:
                return finish("error", urls_done, chunks_done, rc,
                              "the tool exited %d after %d of %d feed URLs" % (rc, urls_done, total),
                              EXIT_ERROR)

            if args.transform:
                transform = shlex.split(args.transform)
                transform = substitute(transform, str(chunk_file), str(chunk_out))
                tr = subprocess.run(transform, capture_output=True, text=True)
                if tr.returncode != 0:
                    return finish("error", urls_done, chunks_done, tr.returncode,
                                  "the transform exited %d on chunk %d: %s"
                                  % (tr.returncode, index, (tr.stderr or "").strip()[:200]), EXIT_ERROR)
                produced = tr.stdout
            else:
                produced = chunk_out.read_text(encoding="utf-8", errors="replace") if chunk_out.is_file() else ""

            if produced:
                with out_path.open("a", encoding="utf-8") as fh:
                    fh.write(produced if produced.endswith("\n") else produced + "\n")
            urls_done += len(chunk_urls)
            chunks_done += 1

    if log:
        log.close()
    return finish("complete", urls_done, chunks_done, tool_exit, "", EXIT_COMPLETE)


if __name__ == "__main__":
    raise SystemExit(main())
