"""The three scanner invocations, tested against stubs that behave like the real tools.

Each test here fails on the version of scripts/run_late_fed_scanners.sh that ran on 2026-12-17 and passes
after it:

* dalfox died with "panic: close of closed channel" in chromedp, the headless browser it uses for DOM XSS
  and inJS verification. The invocation did not ask it to skip that browser.
* corsy announced "- No valid URLs to test." over a 23-URL feed. Its own code reads `-i` only when stdin
  is a TTY, and on a runner stdin is a pipe, so the feed was never read.
* crlfuzz printed its banner, exited 0 after 55 ms over 40 URLs, and the stage recorded "empty" - which is
  a claim about the target. Nothing attempted is not nothing found.
"""
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SCRIPT = REPO / "scripts" / "run_late_fed_scanners.sh"


def a_run(tmp_path: Path) -> Path:
    rd = tmp_path / "results" / "1-1"
    for d in ("feed", "targeted", "logs", "meta/phases", ".tmp"):
        (rd / d).mkdir(parents=True, exist_ok=True)
    (rd / "feed" / "dalfox_urls.txt").write_text("https://a.example/?q=1\nhttps://a.example/?q=2\n")
    (rd / "feed" / "corsy_urls.txt").write_text("".join("https://a.example/%d\n" % i for i in range(23)))
    (rd / "feed" / "crlf_urls.txt").write_text("https://a.example/x\nhttps://a.example/y\n")
    (rd / "feed" / "arjun_endpoints.txt").write_text("")
    return rd


def stub(bindir: Path, name: str, body: str) -> None:
    p = bindir / name
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IEXEC)


def run_script(tmp_path: Path, corsy_py: Path, extra_env=None):
    rd = a_run(tmp_path)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stub(bindir, "dalfox", 'echo "$@" > "%s"\nexit 0\n' % (tmp_path / "dalfox.argv"))
    stub(bindir, "crlfuzz", 'echo banner\nexit 0\n')      # banner, no work, exit 0 - the 55 ms case
    env = dict(os.environ)
    env.update({"PATH": str(bindir) + ":" + env.get("PATH", ""), "LATE_FED_SKIP_FEEDS": "1",
                "CORSY_PY": str(corsy_py), "TARGET": "a.example",
                # The UA gate refuses every scanner without it, which is correct and is not what these
                # tests are about.
                "SCAN_USER_AGENT": "harness-test/1.0 (+https://example.invalid/contact)"})
    env.update(extra_env or {})
    cp = subprocess.run(["bash", str(SCRIPT), str(rd), "a.example"], env=env,
                        capture_output=True, text=True, timeout=120)
    phase = rd / "meta" / "phases" / "late_fed_scanners.json"
    return cp, (json.loads(phase.read_text()) if phase.is_file() else {}), rd


def corsy_stub(tmp_path: Path) -> Path:
    """Corsy's real behaviour: -i is read only when stdin is a TTY, otherwise stdin is the feed."""
    p = tmp_path / "corsy_stub.py"
    p.write_text(
        "import json, sys\n"
        "args = sys.argv[1:]\n"
        "out = args[args.index('-o') + 1] if '-o' in args else None\n"
        "urls = [] if sys.stdin.isatty() else [l.strip() for l in sys.stdin if l.strip()]\n"
        "if not urls:\n"
        "    print(' - No valid URLs to test.')\n"
        "    raise SystemExit(0)\n"
        "json.dump({'https://a.example': {'found': 'none'}} if False else [], open(out, 'w'))\n"
        "print(' - %d URLs' % len(urls))\n")
    return p


def test_dalfox_is_told_to_skip_the_headless_browser_that_panicked(tmp_path):
    cp, _phase, rd = run_script(tmp_path, corsy_stub(tmp_path))
    argv = (tmp_path / "dalfox.argv").read_text()
    assert "--skip-headless" in argv, "dalfox would allocate the browser that panicked: %r" % argv
    assert "--skip-bav" in argv, argv


def test_corsy_is_fed_on_stdin_because_it_ignores_dash_i_when_stdin_is_a_pipe(tmp_path):
    cp, phase, rd = run_script(tmp_path, corsy_stub(tmp_path))
    log = (rd / "logs" / "corsy.stdout.log").read_text()
    assert "23 URLs" in log, "corsy did not receive the 23-URL feed: %r" % log[:300]
    assert "No valid URLs to test." not in log
    assert phase.get("states", {}).get("corsy") != "refused", phase.get("states")


def test_a_tool_that_exits_zero_in_milliseconds_attempted_nothing_and_is_not_empty(tmp_path):
    cp, phase, rd = run_script(tmp_path, corsy_stub(tmp_path))
    states = phase.get("states") or {}
    assert states.get("crlfuzz") == "error", "a 0-ms run over 2 URLs read as %r" % states.get("crlfuzz")
    assert "attempted nothing" in (phase.get("states_why") or {}).get("crlfuzz", ""), phase.get("states_why")


def test_the_four_states_and_the_floor_in_one_place():
    sys.path.insert(0, str(REPO / "scripts"))
    import late_scanner_states as lss
    # not run: the feed was empty, the guard refused, or the tool is missing
    assert lss.classify(0, "", 0, 0, 0)[0] == "empty"          # nothing to say, and nothing attempted
    assert lss.classify(0, "", 0, 40, 0, not_run=True)[0] == "not_run"
    # error: a crash, or a zero-exit run that came back in milliseconds over a real feed
    assert lss.classify(2, "panic: close of closed channel", 0, 40, 280000)[0] == "error"
    assert lss.classify(0, "banner", 0, 40, 55)[0] == "error"
    # refused: the tool's own sentence
    state, why = lss.classify(0, " - No valid URLs to test.", 0, 23, 900)
    assert state == "refused" and "No valid URLs to test." in why, (state, why)
    # empty: zero exit, a real attempt, nothing found
    assert lss.classify(0, "", 0, 40, 60000)[0] == "empty"
    assert lss.classify(0, "", 3, 40, 60000)[0] == "findings"
