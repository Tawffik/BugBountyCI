#!/usr/bin/env python3
"""Fault injection against the real Zero Track workflow (BugBountyCI).

Runs the workflow's own shell steps, extracted from
.github/workflows/zero-track-hunter.yml with `${{ }}` expressions rendered to
concrete values, inside a throwaway copy of the repo. Each scenario breaks one
thing and records what the pipeline says afterwards:

  * the step's exit code and what GitHub Actions would have shown (a step with
    `continue-on-error: true` is green whatever it returns),
  * the Phase Failure Gate's exit code - the only step in the workflow that can
    redden the run,
  * the Pipeline Health Report's verdict line and flags.

Usage: python3 fault_inject.py [--repo DIR] [--out DIR] [--only NAME]
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
import re
import shutil
import subprocess
from pathlib import Path

import yaml

TS = "99001-7"          # results/<TIMESTAMP>
TARGET = "aiven.io"     # authorised apex; target of the measured 2026-12-13 incident

EXPR = re.compile(r"\$\{\{\s*([^}]+?)\s*\}\}")

# tools the health report checks for; stubbed as present unless a scenario
# deliberately removes them, so each scenario isolates one fault
SCANNER_TOOLS = [
    "subfinder", "httpx", "katana", "dnsx", "assetfinder", "waybackurls", "gau",
    "gf", "uro", "alterx", "naabu", "ffuf", "gowitness", "asnmap", "nikto",
    "wpscan", "amass", "cariddi", "gitleaks", "trufflehog", "mantra", "dalfox",
    "subzy", "crlfuzz", "waymore", "hakrawler", "gospider", "nuclei",
]
HEALTH_TOOLS = ["nikto", "wpscan", "gowitness", "subfinder", "httpx", "dnsx",
                "katana", "amass", "cariddi", "gitleaks", "trufflehog", "mantra",
                "dalfox", "subzy", "crlfuzz"]
CRAWLERS = ["katana", "gau", "waybackurls", "hakrawler", "gospider", "waymore"]
CRITICAL_PHASES = ["dns_resolve", "gate_live", "gate_urls", "github_recon",
                   "smart_fuzzing", "information_disclosure", "ssrf", "open_redirect",
                   "access_control", "port_scan", "live_probe", "url_collection", "arjun"]


def render_map() -> dict:
    return {
        "env.TARGET": TARGET,
        "env.TIMESTAMP": TS,
        "env.NETWORK_MODE": "direct_then_tor",
        "env.USE_TOR": "false",
        "env.HUNTING_MODE": "normal",
        "env.SKIP_HEAVY_SCAN": "false",
        "env.ENABLE_WAF_BYPASS": "false",
        "env.ENABLE_GIT_EXPOSURE": "true",
        "env.ENABLE_SOURCE_MAPS": "true",
    }


def render(text: str) -> str:
    table = render_map()

    def rep(m):
        key = m.group(1)
        if key in table:
            return table[key]
        if key.startswith(("secrets.", "inputs.", "env.")):
            return ""      # secrets start absent; scenarios add the ones they need
        return ""

    return EXPR.sub(rep, text)


class WF:
    def __init__(self, repo: Path):
        self.repo = repo
        self.doc = yaml.safe_load(
            (repo / ".github/workflows/zero-track-hunter.yml").read_text())
        self.steps = self.doc["jobs"]["full_scan"]["steps"]
        self.by_name = {s.get("name"): s for s in self.steps}

    def run_block(self, name: str) -> str:
        step = self.by_name[name]
        if "run" not in step:
            raise KeyError(f"step {name!r} has no run block")
        return render(step["run"])


def base_env(sb: Path, extra_path: str = "") -> dict:
    path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    return {
        "PATH": (extra_path + ":" + path) if extra_path else path,
        "HOME": str(sb),
        "TARGET": TARGET,
        "TIMESTAMP": TS,
        "HUNTING_MODE": "normal",
        "NETWORK_MODE": "direct_then_tor",
        "USE_TOR": "false",
        "SKIP_HEAVY_SCAN": "false",
        "ENABLE_WAF_BYPASS": "false",
        "ENABLE_GIT_EXPOSURE": "true",
        "ENABLE_SOURCE_MAPS": "true",
        "PYTHONUNBUFFERED": "1",
        "GITHUB_ENV": str(sb / "gha_env"),
        "GITHUB_STEP_SUMMARY": str(sb / "gha_summary.md"),
        "GITHUB_WORKSPACE": str(sb),
        "RUNNER_TEMP": str(sb / "runner_tmp"),
        # The scope authority the harness seeded its hosts into. Without it the scope step reads
        # whatever the repo happens to carry, which in a clean checkout is nothing, and every
        # transcript records "scope filter kept 0 of N" instead of the fault it was written for.
        "BB_SCOPE_DATA": str(sb / "scope"),
        "SCAN_USER_AGENT": "fault-injection-harness",
    }


def absorb_github_env(env: dict, sb: Path) -> dict:
    f = sb / "gha_env"
    if f.exists():
        for line in f.read_text(errors="replace").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                env[k] = v
    return env


def run_script(sb: Path, text: str, env: dict, label: str,
               kill_after: int | None = None) -> dict:
    script = sb / f"_step_{label}.sh"
    script.write_text(text)
    cmd = ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)]
    if kill_after:
        # GitHub kills a step that hits timeout-minutes with SIGKILL.
        cmd = ["timeout", "-s", "KILL", str(kill_after)] + cmd
    cp = subprocess.run(cmd, cwd=sb, env=env, capture_output=True, text=True)
    return {"exit_code": cp.returncode, "stdout": cp.stdout, "stderr": cp.stderr}


def sandbox(repo: Path, out: Path, name: str) -> Path:
    sb = out / f"sb_{name}"
    shutil.rmtree(sb, ignore_errors=True)
    shutil.copytree(repo, sb, ignore=shutil.ignore_patterns(".git"))
    (sb / "runner_tmp").mkdir(exist_ok=True)
    # The authority is a fixture, not the private scope repo (2026-12-16). Without this, a clean
    # checkout cannot regenerate its own transcripts: the file is absent, and the real authority
    # refuses the harness's seeded hosts, which turns the control case into a red.
    fixture = Path(__file__).resolve().parent / "fixtures" / "authoritative_scope.yaml"
    if fixture.exists():
        (sb / "scope").mkdir(parents=True, exist_ok=True)
        shutil.copy2(fixture, sb / "scope" / "authoritative_scope.yaml")
    return sb


def results_dir(sb: Path) -> Path:
    return sb / "results" / TS


def prepare_results(wf: WF, sb: Path) -> None:
    env = base_env(sb)
    run_script(sb, wf.run_block("📂 Create Results Directory"), env, "mkdir")


def stub_tools(sb: Path, names, body: str = "exit 0\n") -> str:
    d = sb / "_stubbin"
    d.mkdir(exist_ok=True)
    for name in names:
        p = d / name
        p.write_text("#!/bin/sh\n" + body)
        p.chmod(0o755)
    return str(d)


def authority_hosts(sb: Path) -> list[str]:
    """Concrete in-scope hostnames under the authority for TARGET."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("cl", sb / "scope/check_lanes.py")
    cl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cl)
    allow, _deny = cl.load(str(sb / "scope/authoritative_scope.yaml"))
    hosts = [p for p in allow if "*" not in p and p == p.lower()]
    hosts = [h for h in hosts if h == TARGET or h.endswith("." + TARGET)]
    return hosts or [TARGET]


def seed_surface(sb: Path, n_hosts: int = 6, urls_per_host: int = 4) -> dict:
    """A plausible in-scope surface so health rows have data to compare."""
    rd = results_dir(sb)
    hosts = authority_hosts(sb)[:n_hosts]
    rd.mkdir(parents=True, exist_ok=True)
    for p in ("subdomains", "live", "urls", "logs", "meta/phases"):
        (rd / p).mkdir(parents=True, exist_ok=True)
    (rd / "subdomains/all_subs.txt").write_text("\n".join(hosts) + "\n")
    (rd / "subdomains/resolved.txt").write_text("\n".join(hosts) + "\n")
    (rd / "live/live.txt").write_text("\n".join(f"https://{h}" for h in hosts) + "\n")
    (rd / "urls/all.txt").write_text(
        "\n".join(f"https://{h}/p{j}" for h in hosts for j in range(urls_per_host)) + "\n")
    # A real run states its own count before the gate reads it (scripts/pipeline_lib.sh writes
    # this line). Without it the gate falls back to counting the file and records a phase
    # failure - correct in production, but in the control scenario it would make an unfaulted
    # run look like a failed one, and a suite whose clean case is red cannot prove anything.
    url_count = len(hosts) * urls_per_host
    (rd / "logs/statements.log").write_text(
        "%s url_collection urls=%d\n" % (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), url_count))
    # the stages this harness does not drive still reported ok, so the only thing
    # that can move the gate is the fault under test
    for name in CRITICAL_PHASES:
        # not_run, not ok (2026-12-16). The harness seeds a surface and runs the two gates it is
        # testing; it does not run these stages. Recording them "ok" made the stage-IO gate demand
        # outputs the harness never produced, so the control transcript recorded BROKEN and the
        # six transcripts' pin could never be moved. A stage that did not run says so.
        (rd / f"meta/phases/{name}.json").write_text(
            '{"phase":"%s","status":"not_run","detail":"the fault harness seeded this surface; the stage did not run"}\n' % name)
    return {"hosts": hosts}


def steps_ctx(step: dict | None, exit_code: int) -> dict:
    """What GitHub would put in the steps context for the step that just ran."""
    if not step:
        return {}
    sid = step.get("id") or "s_unknown"
    if exit_code == 0:
        outcome = "success"
    elif exit_code < 0:
        outcome = "cancelled"          # killed at the ceiling
    else:
        outcome = "failure"
    return {sid: {"outcome": outcome, "conclusion": "success"}}


def phase_failure_gate(wf: WF, sb: Path, env: dict, step: dict | None = None,
                       exit_code: int = 0) -> dict:
    # the workflow runs the health report before the gate, and the gate reads it
    health_report(wf, sb, env)
    env = dict(env)
    env["STEPS_JSON"] = json.dumps(steps_ctx(step, exit_code))
    r = run_script(sb, wf.run_block("🚦 Phase Failure Gate"), env, "gate")
    return {
        "exit_code": r["exit_code"],
        "stdout": r["stdout"].strip(),
        "run_conclusion": "red" if r["exit_code"] else "green",
        "steps": steps_ctx(step, exit_code),
    }


def health_report(wf: WF, sb: Path, env: dict) -> dict:
    r = run_script(sb, wf.run_block("🏥 Pipeline Health Report"), env, "health")
    verdict = ""
    for line in r["stdout"].splitlines():
        if line.startswith("## Overall:"):
            verdict = line.split("## Overall:", 1)[1].strip()
    flags = [l.strip() for l in r["stdout"].splitlines() if l.strip().startswith("- ")]
    return {
        "step_exit": r["exit_code"],
        "step_is_gating": False,      # continue-on-error: true
        "verdict": verdict,
        "flags": flags,
        "report_written": (results_dir(sb) / "meta/pipeline_health.md").exists(),
    }


def phase_failures(sb: Path) -> str:
    f = results_dir(sb) / "logs/phase_failures.txt"
    if not f.exists():
        return "<file absent>"
    return f.read_text(errors="replace").strip() or "<file present, empty>"


def gha_conclusion(step: dict, exit_code: int) -> str:
    if exit_code == 0:
        return "green"
    return "green (continue-on-error: true)" if step.get("continue-on-error") else "red"


def tail(text: str, n: int = 3) -> list[str]:
    return [l for l in text.strip().splitlines() if l.strip()][-n:]


# --------------------------------------------------------------------------
# scenarios
# --------------------------------------------------------------------------

def sc_control(wf: WF, out: Path) -> dict:
    """Control: nothing broken. Proves the harness can produce a clean run."""
    sb = sandbox(wf.repo, out, "control")
    prepare_results(wf, sb)
    seed_surface(sb)
    bindir = stub_tools(sb, SCANNER_TOOLS)
    env = base_env(sb, bindir)
    r1 = run_script(sb, wf.run_block("🚦 Quality Gate — Live surface"), env, "gate_live")
    r2 = run_script(sb, wf.run_block("🚦 Quality Gate — URL surface"), env, "gate_urls")
    env = absorb_github_env(env, sb)
    return {
        "fault": "none (control)",
        "step_exit": {"gate_live": r1["exit_code"], "gate_urls": r2["exit_code"]},
        "phase_files": sorted(p.name for p in (results_dir(sb) / "meta/phases").glob("*.json")),
        "phase_failures": phase_failures(sb),
        "gate": phase_failure_gate(wf, sb, env, wf.by_name["🚦 Quality Gate — Live surface"], r1["exit_code"]),
        "health": health_report(wf, sb, env),
    }


def sc_scope(wf: WF, out: Path) -> dict:
    """Fault 1: attack the scope step itself."""
    sb = sandbox(wf.repo, out, "scope")
    body = wf.run_block("🔒 Verify Target Is In Authorized Scope")
    env = base_env(sb)

    import importlib.util
    spec = importlib.util.spec_from_file_location("cl", sb / "scope/check_lanes.py")
    cl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cl)
    allow, _deny = cl.load(str(sb / "scope/authoritative_scope.yaml"))
    apex = TARGET

    cases = {}
    for label, value in [
        ("wildcard_pattern", "*.aiven.io"),
        ("outside_authority", "definitely-not-in-scope-xyz.example"),
        ("authorised_apex", apex),
    ]:
        e = dict(env)
        e["TARGET_INPUT"] = value
        (sb / "scope.txt").write_text("")
        r = run_script(sb, body, e, "scope_" + label)
        pats = [l for l in (sb / "scope.txt").read_text(errors="replace").splitlines()
                if l.strip() and not l.startswith("#")]
        cases[label] = {
            "input": value,
            "exit_code": r["exit_code"],
            "gha": gha_conclusion(wf.by_name["🔒 Verify Target Is In Authorized Scope"],
                                  r["exit_code"]),
            "scope_txt_patterns": pats,
            "invented_patterns": [p for p in pats if p not in allow],
            "stderr_tail": tail(r["stderr"], 2),
        }
    return {"fault": "scope step: wildcard / unauthorised / apex-only target",
            "cases": cases,
            "phase_failures": phase_failures(sb)}


def sc_phase_write(wf: WF, out: Path) -> dict:
    """Fault 2: break a phase write - the status file never lands."""
    sb = sandbox(wf.repo, out, "phase_write")
    prepare_results(wf, sb)
    seed_surface(sb)
    bindir = stub_tools(sb, SCANNER_TOOLS)
    env = base_env(sb, bindir)
    ph = results_dir(sb) / "meta/phases"
    ph.mkdir(parents=True, exist_ok=True)
    (ph / "gate_live.json").unlink(missing_ok=True)
    ph.chmod(0o500)                     # a full disk / bad mount, from the step's view
    step = wf.by_name["🚦 Quality Gate — Live surface"]
    r = run_script(sb, wf.run_block("🚦 Quality Gate — Live surface"), env, "gate_live")
    ph.chmod(0o700)
    env = absorb_github_env(env, sb)
    return {
        "fault": "phase write: results/<TS>/meta/phases made unwritable",
        "step_exit": r["exit_code"],
        "gha": gha_conclusion(step, r["exit_code"]),
        "phase_json_written": (ph / "gate_live.json").exists(),
        "stderr_tail": tail(r["stderr"], 2),
        "phase_failures": phase_failures(sb),
        "gate": phase_failure_gate(wf, sb, env, step, r["exit_code"]),
        "health": health_report(wf, sb, env),
    }


def sc_kill_ceiling(wf: WF, out: Path) -> dict:
    """Fault 3: a step killed at its ceiling (URL Collection)."""
    sb = sandbox(wf.repo, out, "kill_ceiling")
    prepare_results(wf, sb)
    seed_surface(sb)
    (results_dir(sb) / "urls/all.txt").write_text("")      # nothing collected yet
    (results_dir(sb) / "meta/phases/url_collection.json").unlink(missing_ok=True)
    stubs = {t: "sleep 600\n" for t in CRAWLERS}
    stubs.update({t: "exit 0\n" for t in SCANNER_TOOLS if t not in CRAWLERS})
    bindir = stub_tools(sb, stubs)
    env = base_env(sb, bindir)
    step = wf.by_name["📜 URL Collection"]
    r = run_script(sb, wf.run_block("📜 URL Collection"), env, "urls", kill_after=8)
    env = absorb_github_env(env, sb)
    return {
        "fault": "kill at ceiling: URL Collection SIGKILLed mid-run",
        "step_exit": r["exit_code"],
        "gha": gha_conclusion(step, r["exit_code"]),
        "urls_collected": len((results_dir(sb) / "urls/all.txt").read_text().split()),
        "phase_failures": phase_failures(sb),
        "gate": phase_failure_gate(wf, sb, env, step, r["exit_code"]),
        "health": health_report(wf, sb, env),
    }


def sc_remove_tool(wf: WF, out: Path) -> dict:
    """Fault 4: a tool the pipeline depends on is not installed."""
    sb = sandbox(wf.repo, out, "remove_tool")
    prepare_results(wf, sb)
    seed_surface(sb)
    bindir = stub_tools(sb, [t for t in SCANNER_TOOLS if t not in HEALTH_TOOLS])
    env = base_env(sb, bindir)          # no scanner tools at all
    step = wf.by_name["✅ Verify Tools"]
    r = run_script(sb, wf.run_block("✅ Verify Tools"), env, "verify_tools")
    env = absorb_github_env(env, sb)
    return {
        "fault": "remove a tool: subfinder/httpx/katana/... absent from PATH",
        "step_exit": r["exit_code"],
        "gha": gha_conclusion(step, r["exit_code"]),
        "step_said": [l for l in r["stdout"].splitlines() if "missing" in l][:4],
        "phase_failures": phase_failures(sb),
        "gate": phase_failure_gate(wf, sb, env, step, r["exit_code"]),
        "health": health_report(wf, sb, env),
    }


def sc_remove_key(wf: WF, out: Path) -> dict:
    """Fault 5: the GitHub token the recon phase needs is not configured."""
    sb = sandbox(wf.repo, out, "remove_key")
    prepare_results(wf, sb)
    seed_surface(sb)
    bindir = stub_tools(sb, SCANNER_TOOLS)
    env = base_env(sb, bindir)
    (results_dir(sb) / "meta/phases/github_recon.json").unlink(missing_ok=True)
    for k in ("BBCI_GH_TOKEN", "WORKFLOW_PAT", "GITHUB_TOKEN"):
        env.pop(k, None)
    step = wf.by_name["🕵️ Extended Recon (GitHub / VHosts / Cloud Storage)"]
    r = run_script(sb, wf.run_block("🕵️ Extended Recon (GitHub / VHosts / Cloud Storage)"),
                   env, "ext_recon", kill_after=25)
    env = absorb_github_env(env, sb)
    pj = results_dir(sb) / "meta/phases/github_recon.json"
    return {
        "fault": "remove a key: no BBCI_GH_TOKEN / WORKFLOW_PAT / GITHUB_TOKEN",
        "step_exit": r["exit_code"],
        "gha": gha_conclusion(step, r["exit_code"]),
        "phase_json": pj.read_text().strip() if pj.exists() else "<absent>",
        "step_said": [l for l in r["stdout"].splitlines()
                      if "NOT_CONFIGURED" in l or "token" in l.lower()][:3],
        "phase_failures": phase_failures(sb),
        "gate": phase_failure_gate(wf, sb, env, step, r["exit_code"]),
        "health": health_report(wf, sb, env),
    }


def sc_swallowed(wf: WF, out: Path) -> dict:
    """Fault 6: a step that exits 1 and is swallowed by `|| true`."""
    sb = sandbox(wf.repo, out, "swallowed")
    prepare_results(wf, sb)
    seed_surface(sb)
    bindir = stub_tools(sb, SCANNER_TOOLS)
    env = base_env(sb, bindir)
    # the engine crashes before it can write meta/phases/access_control.json
    (results_dir(sb) / "meta/phases/access_control.json").unlink(missing_ok=True)
    (sb / "scripts/run_access_control.sh").write_text(
        "#!/usr/bin/env bash\necho 'engine crashed: boom' >&2\nexit 1\n")
    step = wf.by_name["🔐 Access-Control Intelligence (V1)"]
    r = run_script(sb, wf.run_block("🔐 Access-Control Intelligence (V1)"),
                   env, "access_control")
    env = absorb_github_env(env, sb)
    return {
        "fault": "swallowed: run_access_control.sh exits 1 behind `|| true`",
        "step_exit": r["exit_code"],
        "gha": gha_conclusion(step, r["exit_code"]),
        "phase_json_written": (results_dir(sb) / "meta/phases/access_control.json").exists(),
        "step_said": tail(r["stderr"], 2),
        "phase_failures": phase_failures(sb),
        "gate": phase_failure_gate(wf, sb, env, step, r["exit_code"]),
        "health": health_report(wf, sb, env),
    }


SCENARIOS = [sc_control, sc_scope, sc_phase_write, sc_kill_ceiling,
             sc_remove_tool, sc_remove_key, sc_swallowed]

REQUIRED_TRANSCRIPT_FIELDS = ("id", "stage", "swallowed_by", "input",
                              "expected_gate_exit", "expected_gate_line")


def workflow_pin(repo: Path) -> dict:
    """The two things a transcript depends on: the gate's body and the step ids."""
    import hashlib
    import yaml
    doc = yaml.safe_load((repo / ".github/workflows/zero-track-hunter.yml").read_text())
    steps = doc["jobs"]["full_scan"]["steps"]
    gate = next(s for s in steps if s.get("name") == "\U0001f6a6 Phase Failure Gate")
    return {
        "gate_step_sha256": hashlib.sha256(gate.get("run", "").encode()).hexdigest(),
        "step_ids_sha256": hashlib.sha256(
            "\n".join(str(s.get("id", "")) for s in steps).encode()).hexdigest(),
    }


def transcript_for(fn_name: str, res: dict, sb: Path) -> dict:
    """One failing run, recorded so it can be replayed and asserted."""
    rd = results_dir(sb)
    phases = {}
    pdir = rd / "meta" / "phases"
    if pdir.is_dir():
        for p in sorted(pdir.glob("*.json")):
            try:
                body = json.loads(p.read_text())
                phases[p.stem] = {"status": body.get("status", "?"),
                                  "detail": body.get("detail", "")}
            except Exception:
                phases[p.stem] = {"status": "malformed", "detail": ""}
    pf = rd / "logs/phase_failures.txt"
    failures = ([l for l in pf.read_text(errors="replace").splitlines() if l.strip()]
                if pf.exists() else None)
    health = ""
    h = rd / "meta/pipeline_health.md"
    if h.exists():
        for line in h.read_text(errors="replace").splitlines():
            if line.startswith("## Overall:"):
                health = line.strip()
                break
    gate = res.get("gate") or {}
    out = gate.get("stdout", "")
    errs = [l.replace("::error::", "") for l in out.splitlines()
            if l.startswith("::error::") and "this run did not measure" not in l]
    expected_line = errs[0] if errs else next(
        (l for l in out.splitlines() if l.startswith("phase failure gate:")), "")
    gha = str(res.get("gha", ""))
    if "continue-on-error" in gha:
        swallowed = "continue-on-error: true"
    elif gha == "green":
        swallowed = "the step exits 0 - it reports the problem and returns success"
    else:
        swallowed = gha or "n/a"
    step_exit = res.get("step_exit")
    return {
        "schema": "bugbountyci.fault_transcript.v1",
        "id": fn_name[3:].replace("_", "-"),
        "stage": {
            "step_id": next(iter((gate.get("steps") or {})), ""),
            "description": res.get("fault", ""),
        },
        "swallowed_by": swallowed,
        "input": {
            "fault": res.get("fault", ""),
            "step_exit": step_exit if not isinstance(step_exit, dict) else step_exit,
            "step_said": res.get("step_said") or res.get("stderr_tail") or [],
        },
        "steps_context": gate.get("steps") or {},
        "phases": phases,
        "phase_failures": failures,
        "health_overall": health,
        "expected_gate_exit": gate.get("exit_code"),
        "expected_gate_line": expected_line,
        "gate_stdout": out.splitlines(),
        "recorded_on": "offline harness (no runner); steps context synthesized from the "
                       "step's real exit code: failure if non-zero, cancelled if killed",
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="/tmp/work/repo")
    ap.add_argument("--out", default="/tmp/work/fi/out")
    ap.add_argument("--only", default="")
    ap.add_argument("--transcripts", default="", help="write one JSON transcript per scenario here")
    a = ap.parse_args()
    repo = Path(a.repo).resolve()
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    wf = WF(repo)
    results = []
    for fn in SCENARIOS:
        if a.only and a.only not in fn.__name__:
            continue
        print(f"== {fn.__name__}", flush=True)
        try:
            res = fn(wf, out)
        except Exception as exc:
            res = {"fault": fn.__name__, "harness_error": f"{type(exc).__name__}: {exc}"}
        res["scenario"] = fn.__name__
        results.append(res)
        if a.transcripts and (res.get("gate") or {}).get("exit_code") is not None:
            sb = out / f"sb_{fn.__name__[3:]}"
            t = transcript_for(fn.__name__, res, sb)
            t["workflow_sha256"] = __import__("hashlib").sha256(
                (wf.repo / ".github/workflows/zero-track-hunter.yml").read_bytes()).hexdigest()
            t["workflow_pin"] = workflow_pin(wf.repo)
            missing = [f for f in REQUIRED_TRANSCRIPT_FIELDS if not t.get(f) and t.get(f) != 0]
            if missing:
                print("TRANSCRIPT MISSING", missing)
            Path(a.transcripts).mkdir(parents=True, exist_ok=True)
            (Path(a.transcripts) / f"{t['id']}.json").write_text(json.dumps(t, indent=2) + "\n")
            print("transcript", t["id"], t["expected_gate_exit"], t["expected_gate_line"][:90])
        print(json.dumps(res, indent=2)[:2500], flush=True)
    (out / "results.json").write_text(json.dumps(results, indent=2))
    print("wrote", out / "results.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
