# Correction: the "empty" CORS, XSS and CRLF readings were not measurements

Written 2026-12-16, after run 49736963090's step log and artifact showed that three scanners were
recorded as having found nothing over a non-empty input and none of them scanned it. This file
corrects the readings. It does not delete them: the original line stays, and the correction sits
beside it.

The evidence below is quoted in full because it lives in run artifacts that expire five days after
the run. A correction that points at an expired artifact is a claim again.

## What was said

Run 49736236111, `report/final_report.html`, the run's own Professional Report:

    line 254: ✅ Dalfox XSS findings: empty - the stage left its output file empty and recorded no failure.
    line 257: ✅ CRLFuzz findings: empty - the stage left its output file empty and recorded no failure.
    line 256: ⚪ Corsy CORS findings: not_configured (corsy) - needs corsy, which this run does not have.

The same three lines were printed for every run that used `scripts/run_late_fed_scanners.sh`, which
is every run from 2026-12-15 onward: 49649482239, 49703413629, 49736236111, 49736963090. The
generator is `scripts/run_states.py`, step 6 of `resolve()`: "a file with nothing in it, and no
record of a failure ... This is a measurement: the tool ran, wrote its output, and the target has
nothing there."

## Correction, beside each line

**Dalfox XSS findings: empty** - UNFOUNDED. In run 49736963090 dalfox started at 10:32:04.308 over
40 feed URLs, ran 28 minutes, and `logs/dalfox.log` is 378 bytes of Go crash:

    panic: close of closed channel
    goroutine 363913 [running]:
    github.com/chromedp/chromedp.(*ExecAllocator).Allocate.func2()

The process died abnormally and the artifact does not record whether it finished the list. The
stage was still printed as "0 findings over 40 feed URLs (empty - a real result over a non-empty
input)" at 11:00:11.848.

**CRLFuzz findings: empty** - UNFOUNDED. In run 49736963090 crlfuzz started at 11:00:12.136 over 40
feed URLs and the stage recorded its result at 11:00:12.191. Fifty-five milliseconds is not 40
HTTP requests. `logs/crlfuzz.log` is 357 bytes and contains only its ASCII banner.

**Corsy CORS findings** - UNFOUNDED, and worse than unfounded where it ran at all. In run
49736963090 corsy started at 11:00:11.902 over 23 feed URLs and its own output, 107 ms later, says:

    - No valid URLs to test.

It tested none of the 23. The feed is plain URLs (`http://doctolib.fr/api`, ...) and corsy rejects
all of them, so the zero is a fact about the feed's shape, not about doctolib's CORS posture. In
49736236111 the report's own line calls corsy `not_configured` while corsy was installed and had
been installed since the toolchain step - a second, different error in the same row.

## The mechanism, corrected in the same night

`scripts/run_late_fed_scanners.sh` created each findings file with `: >` before the tool ran and
ended every invocation with `|| true`, so the empty file was guaranteed and the exit status was
never recorded. `scripts/input_guard.py result` then classified from the file alone. Fixed in
ada43da: no truncate-before, exit status and the tool's own words are kept, and the guard has four
states (error, refused, empty, findings). `scripts/run_states.py` now reads that ledger before it
calls a stage empty, and has a fifth state of its own, `refused`.

## Outside the estate

Nothing found. Checked: this repo's docs and measurements for a prose claim that CORS, XSS or CRLF
came back clean (none), `Tawffik/zero-track-harness` for the same (none), the observation database
for emails and phone messages mentioning CORS, XSS or CRLF since 2026-12-01 (none), and memory for
a submitted report or a note to the user relying on those classes (none). If a submission or a
message exists outside these sources, it is not in anything this lane can read, and it would need
to be found where it lives.
