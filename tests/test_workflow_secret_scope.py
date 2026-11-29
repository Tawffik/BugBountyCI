"""Secrets must be step-scoped in zero-track-hunter.yml, never workflow-level env."""
import re
from pathlib import Path
import pytest

yaml = pytest.importorskip("yaml")
WF = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "zero-track-hunter.yml"
SECRETS = ("DISCORD_WEBHOOK ANTHROPIC_API_KEY OPENROUTER_API_KEY GROQ_API_KEY GEMINI_API_KEY OPENAI_API_KEY "
           "CEREBRAS_API_KEY TOKENROUTER_API_KEY EXPERIENTIAL_LABS_API_KEY TOR_BRIDGE_LINES PDCP_API_KEY "
           "AUTH_COOKIE AUTH_HEADER URLSCAN_API_KEY VIRUSTOTAL_API_KEY").split()
SCRIPT_VARS = {"scripts/url_collection.sh": {"AUTH_COOKIE", "AUTH_HEADER", "URLSCAN_API_KEY", "VIRUSTOTAL_API_KEY"},
               "scripts/live_host_probing.sh": {"AUTH_COOKIE", "AUTH_HEADER"},
               "scripts/run_late_fed_scanners.sh": {"AUTH_COOKIE"}}
SECRET_EXPR = re.compile(r"\$\{\{\s*secrets\.(\w+)")


def load():
    return yaml.safe_load(WF.read_text())


def steps():
    for job in load()["jobs"].values():
        yield from job.get("steps", [])


def test_no_secret_in_workflow_level_env():
    env = load().get("env", {})
    bad = [k for k, v in env.items() if k in SECRETS or SECRET_EXPR.search(str(v))]
    assert not bad, f"workflow-level env must not hold secrets: {bad}"


def test_no_secret_in_job_level_env():
    for name, job in load()["jobs"].items():
        bad = [k for k, v in (job.get("env") or {}).items() if k in SECRETS or SECRET_EXPR.search(str(v))]
        assert not bad, f"job {name} env holds secrets: {bad}"


def test_every_step_that_uses_a_secret_declares_it():
    for st in steps():
        text = "\n".join(l for l in str(st.get("run", "")).splitlines() if not l.lstrip().startswith("#"))
        used = {v for v in SECRETS if re.search(r"\b" + v + r"\b", text)}
        for script, vs in SCRIPT_VARS.items():
            if script in text and "Pipeline Health Report" not in str(st.get("name")):
                used |= vs
        if "Pipeline Health Report" in str(st.get("name")):
            continue
        env = st.get("env") or {}
        missing = [v for v in used if not SECRET_EXPR.search(str(env.get(v, "")))]
        assert not missing, f"step {st.get('name')!r} uses {missing} without step-level secret env"


def test_step_secrets_are_not_self_referencing_env():
    for st in steps():
        for k, v in (st.get("env") or {}).items():
            if k not in SECRETS:
                continue
            assert str(v).strip() != "${{ env.%s }}" % k, f"{st.get('name')!r}: {k} reads a removed workflow env"


def test_secret_steps_are_few():
    n = sum(1 for st in steps() if any(SECRET_EXPR.search(str(v)) for v in (st.get("env") or {}).values()))
    assert 0 < n <= 20


def test_discord_if_does_not_use_env_secret():
    for st in steps():
        if "Discord" in str(st.get("name")):
            assert "env.DISCORD_WEBHOOK" not in str(st.get("if", ""))
            assert "${{ env.DISCORD_WEBHOOK }}" not in str(st.get("run", ""))
