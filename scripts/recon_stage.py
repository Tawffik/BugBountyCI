#!/usr/bin/env python3
"""recon_stage - S2 and S3 as one stage that runs the tools and writes the files.

Why this exists. The recon on the last target was hand work in a sandbox, and the chain around it had
stages that produced nothing: five of them, measured in the whole-chain audit. The owner asked whether
our own automation is supposed to do the recon, properly, and produce everything expected of it. The
answer was no, and this is the stage that makes it yes.

What it is not. It is not a second place where scope is decided. Every host it would probe is checked
against the programme's own published scope record first, and a host that is not explicitly in scope
with a source and a date is refused before anything is sent. That check is inside the stage because
the last out-of-scope recon came from leaving it to whoever ran the tools.

The three artefacts it writes, named for the stage that owns them:

  S2-hosts-<date>.tsv      one line per discovered name, with the source that produced it
  S2-live-<date>.tsv       one line per host, live or refused, with the technique that decided it
  S3-endpoints-<date>.tsv  one line per endpoint, what it takes and what it returns

And the record of what it did not do:

  COVERAGE-<date>.json / .md   every source searched with its count, every refusal with its reason,
                               and everything it could not search with the reason it could not.

A recon run that cannot say what it did not cover is the same defect as a gate printing its own
default as if it were the rule.

Failures. A missing tool is a hard stop that names the tool, because a smaller answer that looks like a
complete one is worse than no answer. A tool that runs and fails is recorded as failed with its exit
code and stderr, not as a zero. A source that needs a key it has not been given is recorded as not
searched, with that reason, rather than silently omitted.

    python3 scripts/recon_stage.py --check-tools
    python3 scripts/recon_stage.py --target cloudinary --domain example.com --out results/<run>/recon
    python3 scripts/recon_stage.py --self-test

Exit: 0 wrote the artefacts, 1 the stage ran but a source failed, 2 cannot run (missing tool, no scope
authority, bad arguments), 3 the self-test failed.
"""
from __future__ import annotations

import argparse
import datetime
import json
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

# Two sets, because they answer different questions. A required tool's absence is a hard stop: without it the
# stage cannot produce what it promises. An optional tool's absence does not stop the run, but it is written into
# the coverage file with the reason, in the same place and the same shape as the sources that were searched - a
# coverage file that lists four sources and silently omits the three tools it could not run is the same defect as
# a green run that never ran a scanner.
REQUIRED_TOOLS = ("subfinder", "httpx", "dnsx", "katana", "gau")
OPTIONAL_TOOLS = ("chaos", "amass", "waybackurls", "assetfinder", "findomain")
TOOLS = REQUIRED_TOOLS + OPTIONAL_TOOLS

# Passive discovery: these query third-party indexes, not the target, so they take no pacing flag.
DISCOVERY = (
    ("subfinder", ["subfinder", "-d", "{domain}", "-silent"]),
    ("assetfinder", ["assetfinder", "--subs-only", "{domain}"]),
    # findomain is where most of doctolib.fr's names came from: of the 69 names this stage still missed after
    # certificate transparency, 63 are in the workflow's own findomain.txt. It is a passive index query, so it takes no
    # pacing flag and costs the target nothing.
    ("findomain", ["findomain", "-t", "{domain}", "-q"]),
    ("amass", ["amass", "enum", "-passive", "-d", "{domain}", "-silent"]),
    ("chaos", ["chaos", "-d", "{domain}", "-silent"]),
)
# On 2026-12-16 this stage discovered 50 names for doctolib.fr with its own subfinder while the workflow's own
# enumeration found 138, so the stage that does the scope-checked measurement was measuring a third of the surface.
# Certificate transparency is the cheapest way to close that gap: it is one query to a third-party index, it does not
# touch the target, and it is where most of a programme's forgotten names are. assetfinder joined for the same reason.
CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"
CRTSH_TIMEOUT = 90
# amass gets its own, shorter budget: on doctolib.fr it was given 420s, aborted at 420s, and contributed nothing while
# holding the stage open. A source that cannot finish in the time a stage can afford is a source to bound, not to wait on.
AMASS_TIMEOUT = 240
# URL collection: these do reach the target's own archives or the host itself.
URL_SOURCES = (
    ("gau", ["gau", "--threads", "1", "{domain}"]),
    ("waybackurls", ["waybackurls", "{domain}"]),
    ("katana", ["katana", "-list", "{live_list}", "-silent", "-d", "1"]),
)
PROBE = ("dnsx", "httpx")


def today() -> str:
    return datetime.date.today().isoformat()


def tool_report():
    """[(name, path or None, version or '')]. A missing tool is a name, not a shorter list."""
    out = []
    for name in TOOLS:
        path = shutil.which(name)
        version = ""
        if path:
            try:
                r = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=20)
                version = (r.stdout or r.stderr or "").strip().splitlines()[0][:120] if (r.stdout or r.stderr) else ""
            except Exception:
                version = ""
        out.append((name, path, version))
    return out


def missing_required():
    return [n for n, p, _ in tool_report() if not p and n in REQUIRED_TOOLS]


def unavailable_optional():
    return [n for n, p, _ in tool_report() if not p and n in OPTIONAL_TOOLS]


# ---------------------------------------------------------------- scope, before any request

def _scope_rows(programme: str | None):
    """Rows of published_scope.yaml for one programme, from BB_SCOPE_DATA. Fails closed."""
    try:
        import yaml  # noqa: F401
        here = os.path.dirname(os.path.abspath(__file__))
        scope_dir = os.path.join(os.path.dirname(here), "scope")
        if scope_dir not in sys.path:
            sys.path.insert(0, scope_dir)
        import scope_paths
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"recon_stage: cannot read the scope records ({exc}). Failing closed.")
    try:
        path = scope_paths.published()
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(f"recon_stage: {exc}")
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    rows = doc.get("hosts") or doc.get("host") or []
    if isinstance(rows, dict):
        rows = [dict(v or {}, host=k) for k, v in rows.items()]
    if programme:
        rows = [r for r in rows if str(r.get("program", "")) == programme]
    return rows


def _target_label(args) -> str:
    """What the coverage record calls this run. The workflow passes `--domain` and no `--target`, so the target falls
    back to the domain rather than to None: on 2026-12-15 the title read "Recon coverage - None, 2026-12-15"."""
    return str(getattr(args, "target", None) or getattr(args, "domain", None) or "")


def _status_for(code: int, ok: bool, produced: int = 1, had_input: bool = True) -> str:
    """The tool's own word for what happened, and the one place it is decided.

    A tool killed at its cap is ABORTED. A tool that exited 0 having had input and produced no rows is EMPTY, which is
    never "ok": on 2026-12-15 run 49587074035 recorded `S3 | gau | ok | 0 | 0` while `meta/pipeline_health.md` called
    the same collector broken, because the providers held four records and it returned none. Two records of one fact,
    disagreeing, because "returned nothing" and "collected fine" printed the same word. A collector with nothing to
    work on is SKIPPED, which is also not "ok" - it is a statement about the input, not about the collector.
    """
    if not ok:
        return "aborted" if code == 124 else "failed"
    if produced == 0:
        return "empty" if had_input else "skipped"
    return "ok"


def _phase_verdict(sources) -> tuple:
    """The phase's own status and exit code, from the sources' words.

    FAILED stops the run: a source that errored did not measure anything, and it says so with its exit code.

    EMPTY does not stop it. `empty` is the estate's own word for "it ran correctly and the target has nothing
    here" (docs/RUN_STATES.md), and treating it as fatal is what killed run 49645843257: both archive sources
    came back empty on doctolib.fr, the recon stage exited 1, and 76 steps never ran - so the pipeline
    reported nothing at all about a target on which it had already found 107 hosts and 64 live services. The
    empty source is still named in the coverage record and still counted in this line, so the gap travels
    with the result. It just no longer erases the result.
    """
    failed = [s for s in sources if s.get("status") == "failed"]
    empty = [s for s in sources if s.get("status") == "empty"]
    if failed:
        return "error", 1
    if empty:
        return "degraded", 0
    return "ok", 0


def _host_key(value) -> str:
    """The host part of whatever a tool called it: a bare name, a URL, a name with a port."""
    v = str(value or "").strip().lower()
    if not v:
        return ""
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)
    v = v.split("/")[0].split("?")[0]
    if v.startswith("["):  # [::1]:8080
        return v.split("]")[0].lstrip("[")
    return v.rsplit(":", 1)[0] if v.count(":") == 1 else v


def _pattern_matches(host: str, pattern: str) -> bool:
    """A programme's own pattern: an exact host, or one carrying `*` anywhere (Uber's `*.scaledsolutions*.uber.com`)."""
    p = (pattern or "").lower().strip().strip(".")
    h = (host or "").lower().strip(".")
    if not p or not h:
        return False
    if "*" not in p:
        return h == p
    return re.fullmatch(re.escape(p).replace(r"\*", ".*"), h) is not None


def scope_verdict(host: str, rows, path: str | None = None) -> tuple[bool, str, dict, str]:
    """(allowed, reason, row, kind). An exclusion is checked before an inclusion: the programme's own list wins.

    kind is "excluded", "in-scope" or "unnamed". A host is allowed only by its own in-scope row, and only
    when that row carries a source and a date.
    """
    h = host.lower().strip(".")
    excluded = None
    verdict = None
    for row in rows:
        name = str(row.get("host", "")).lower().strip().strip(".")
        if not name or not _pattern_matches(h, name):
            continue
        source, as_of = row.get("source"), row.get("as_of")
        if row.get("in_scope") is False:
            # A row that names a path excludes that path, not the host: the programme's CSV carries one of these
            # (an out-of-scope URL on an in-scope host), and refusing the whole host would refuse in-scope surface.
            prefix = str(row.get("path_prefix") or "")
            if prefix and (path is None or not path.startswith(prefix)):
                continue
            if excluded is None:
                excluded = (name + (f" path {prefix}" if prefix else ""), source or "no source", as_of or "no date")
            continue
        if row.get("in_scope") is not True:
            continue
        if row.get("rules_read") is not True:
            verdict = verdict or (False, "rules_read is not true", row, "unnamed")
            continue
        if not source or not as_of:
            verdict = verdict or (False, "no source or no date, so the row is ignored", row, "unnamed")
            continue
        verdict = (True, f"in_scope: true ({source}, {as_of})", row, "in-scope")
    if excluded is not None:
        pattern, source, as_of = excluded
        return (False, f"excluded by the programme's own list: {pattern} ({source}, {as_of})", {}, "excluded")
    if verdict is not None:
        return verdict
    return False, "not named in the programme's published scope", {}, "unnamed"


# ---------------------------------------------------------------- running a tool

def fetch_json(url: str, timeout: int = 60):
    """(ok, text, err). A third-party index query; kept injectable so a test never touches the network."""
    import urllib.error
    import urllib.request
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "BugBountyCI/1.0 (+https://github.com/Tawffik/BugBountyCI)",
                                                   "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return True, r.read().decode("utf-8", "replace"), ""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return False, "", f"{type(exc).__name__}: {exc}"


def crtsh_names(domain: str, fetcher=None):
    """Names from certificate transparency for `domain` and its subdomains, deduplicated and lower-cased.

    The response is a list of certificate rows whose `name_value` holds newline-separated names, including wildcards;
    a wildcard is dropped because it names no host this stage can probe.
    """
    fetcher = fetcher or fetch_json
    ok, text, err = fetcher(CRTSH_URL.format(domain=domain), CRTSH_TIMEOUT)
    if not ok:
        return [], err
    try:
        rows = json.loads(text)
    except ValueError as exc:
        return [], f"unparseable response: {exc}"
    names: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        for raw in str((row or {}).get("name_value") or "").splitlines():
            name = raw.strip().lower().lstrip("*.").strip(".")
            if name.endswith("." + domain.lower()) or name == domain.lower():
                names.add(name)
    return sorted(names), ""


def run(cmd, *, timeout=1800, stdin_text=None):
    """(ok, stdout, stderr, code). A crash is a failure with its code, never an empty success."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=stdin_text)
    except FileNotFoundError:
        return False, "", f"not found: {cmd[0]}", 127
    except subprocess.TimeoutExpired:
        return False, "", f"timed out after {timeout}s", 124
    return r.returncode == 0, r.stdout, r.stderr, r.returncode


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="S2 and S3 as one stage: discovery, scope, probe, inventory, coverage.")
    ap.add_argument("--check-tools", action="store_true", help="report every tool and exit")
    ap.add_argument("--self-test", action="store_true", help="prove the mechanics offline with stub tools")
    ap.add_argument("--target", help="programme id, as it appears in the scope record; "
                                     "omit to use every programme's rows in the published scope")
    ap.add_argument("--domain", help="the programme's apex domain")
    ap.add_argument("--out", help="directory to write the artefacts into")
    ap.add_argument("--max-hosts", type=int, default=200, help="cap on hosts probed, recorded in coverage")
    ap.add_argument("--tool-timeout", type=int, default=420,
                    help="seconds each tool gets before it is killed at its cap and recorded as aborted (default 420)")
    ap.add_argument("--max-bundles", type=int, default=20,
                    help="cap on client bundles read, recorded in coverage")
    ap.add_argument("--default-rps", type=float, default=1.0,
                    help="pacing used when the scope record carries no rate limit (default 1/s)")
    ap.add_argument("--note", action="append", default=[],
                    help="a caveat to record in coverage, repeatable (e.g. an oracle not to be trusted)")
    ap.add_argument("--date", default=None, help="date stamped on the artefacts (default: today)")
    args = ap.parse_args(argv)

    if args.self_test:
        return self_test()

    if args.check_tools:
        missing = []
        for name, path, version in tool_report():
            kind = "required" if name in REQUIRED_TOOLS else "optional"
            print(f"{name:12s} {kind:8s} {'MISSING' if not path else path}  {version}")
            if not path and kind == "required":
                missing.append(name)
        if missing:
            print(json.dumps({"phase": "recon_stage", "status": "error",
                              "detail": "missing required tools: " + ", ".join(missing)}))
            return 2
        gone = unavailable_optional()
        if gone:
            print(json.dumps({"phase": "recon_stage", "status": "ok",
                              "detail": "optional tools not installed, recorded in coverage: " + ", ".join(gone)}))
        return 0

    if not args.domain or not args.out:
        ap.error("--domain and --out are required unless --check-tools or --self-test")

    missing = missing_required()
    if missing:
        # A smaller answer that looks complete is worse than no answer. No flag turns this off.
        print(json.dumps({"phase": "recon_stage", "status": "error",
                          "detail": "missing required tools: " + ", ".join(missing)}))
        return 2

    args.crtsh_fetcher = getattr(args, "crtsh_fetcher", None)
    date = args.date or today()
    out = args.out
    os.makedirs(out, exist_ok=True)
    rows = _scope_rows(args.target)

    coverage = {"target": _target_label(args), "domain": args.domain, "date": date,
                "sources": [], "refusals": [], "not_searched": [], "tools": [], "bundles": [],
                "notes": ["no programme-supplied domain-ownership oracle is consulted: the published "
                          "scope rows and each host's own answer are the only authorities this stage uses"]
                         + list(args.note), "max_hosts": args.max_hosts,
                "max_bundles": args.max_bundles}

    for name, path, version in tool_report():
        coverage["tools"].append({"tool": name, "set": "required" if name in REQUIRED_TOOLS else "optional",
                                  "path": path or "", "version": version})

    # 1. discovery
    found: dict[str, set[str]] = {}
    # Certificate transparency first: it is one query, it costs the target nothing, and on doctolib.fr it is where most
    # of the 138 names the workflow found later were sitting while this stage reported 50.
    if os.environ.get("BBCI_NO_CRTSH"):
        # Tests and offline runs: a stage must not reach the network to answer a question about its own logic.
        coverage["not_searched"].append({"source": "crtsh",
                                         "reason": "not searched: BBCI_NO_CRTSH is set, so the index was not queried"})
    else:
        ct_names, ct_err = crtsh_names(args.domain, fetcher=args.crtsh_fetcher)
        for n in ct_names:
            found.setdefault(n, set()).add("crtsh")
        coverage["sources"].append({"stage": "S2", "source": "crtsh",
                                    "command": "GET " + CRTSH_URL.format(domain=args.domain),
                                    "status": "ok" if ct_names else ("failed" if ct_err else "empty"),
                                    "exit": 0 if ct_names else (1 if ct_err else 0),
                                    "count": len(ct_names), "stderr": ct_err[:400]})
    for name, template in DISCOVERY:
        if not shutil.which(name):
            coverage["not_searched"].append(
                {"source": name, "reason": f"not searched: {name} is an optional tool and is not installed"})
            continue
        if name == "chaos" and not os.environ.get("CHAOS_KEY"):
            coverage["not_searched"].append(
                {"source": name, "reason": "CHAOS_KEY is not set, so chaos was not searched"})
            continue
        cmd = [c.format(domain=args.domain) for c in template]
        ok, stdout, stderr, code = run(cmd, timeout=AMASS_TIMEOUT if name == "amass" else args.tool_timeout)
        names = [ln.strip().lower() for ln in stdout.splitlines() if ln.strip()]
        for n in names:
            found.setdefault(n, set()).add(name)
        coverage["sources"].append({"stage": "S2", "source": name, "command": " ".join(cmd),
                                    "status": _status_for(code, ok, produced=len(names), had_input=True),
                                    "exit": code,
                                    "count": len(names), "stderr": (stderr or "").strip()[:400]})

    # 2. scope, before anything is sent
    allowed: dict[str, tuple[str, dict]] = {}
    for host in sorted(found):
        ok, reason, row, kind = scope_verdict(host, rows)
        if ok:
            allowed[host] = (reason, row)
        else:
            coverage["refusals"].append({"host": host, "reason": reason, "kind": kind,
                                         "sources": sorted(found[host]), "sent": 0})
    capped = sorted(allowed)[: args.max_hosts]
    if len(allowed) > len(capped):
        coverage["not_searched"].append(
            {"source": "probe", "reason": f"{len(allowed) - len(capped)} in-scope hosts over the "
                                           f"--max-hosts cap of {args.max_hosts} were not probed"})
    hosts_file = os.path.join(out, f"S2-hosts-{date}.tsv")
    with open(hosts_file, "w", encoding="utf-8") as fh:
        fh.write("host\tsource\tscope\n")
        for host in sorted(found):
            fh.write(f"{host}\t{','.join(sorted(found[host]))}\t"
                     f"{'in scope' if host in allowed else 'refused'}\n")

    # 3. probe: live or refused, with the technique that decided it
    live_file = os.path.join(out, f"S2-live-{date}.tsv")
    endpoints_file = os.path.join(out, f"S3-endpoints-{date}.tsv")
    live_hosts: list[str] = []
    with open(live_file, "w", encoding="utf-8") as fh:
        fh.write("host\tverdict\ttechnique\tstatus\tdetail\n")
        if capped:
            list_path = os.path.join(out, f".hosts-{date}.txt")
            with open(list_path, "w", encoding="utf-8") as lf:
                lf.write("\n".join(capped) + "\n")
            ok, stdout, stderr, code = run([PROBE[0], "-silent", "-a", "-resp", "-l", list_path],
                                           timeout=args.tool_timeout)
            resolved = {ln.split()[0].lower() for ln in stdout.splitlines() if ln.strip()}
            coverage["sources"].append({"stage": "S2", "source": "dnsx",
                                        "command": f"dnsx -silent -a -resp -l {list_path}",
                                        "status": _status_for(code, ok, produced=len(resolved),
                                                              had_input=bool(capped)),
                                        "exit": code,
                                        "count": len(resolved), "stderr": (stderr or "").strip()[:400]})
            rate = None
            for row in allowed.values():
                rps = row[1].get("rate_limit_rps")
                if isinstance(rps, (int, float)) and rps:
                    rate = min(rate, rps) if rate else rps
            if rate is None:
                # An empty field is not "no limit": the stage paces at a conservative default and says so,
                # because a probe that runs unpaced because nothing was recorded is the defect scope_guard exists for.
                rate = args.default_rps
                coverage["notes"].append(
                    f"no rate limit is recorded for this programme; the stage paced at {rate} request(s) "
                    f"per second by default rather than running unpaced")
            cmd = [PROBE[1], "-silent", "-json", "-l", list_path, "-status-code", "-content-type"]
            if rate:
                cmd += ["-rate-limit", str(int(rate))]
            ok, stdout, stderr, code = run(cmd, timeout=args.tool_timeout)
            seen: dict[str, dict] = {}
            raw_seen: list[str] = []
            for line in stdout.splitlines():
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                # httpx keys its JSON by the URL it was given, so an input of `a.example` comes back as
                # `https://a.example/` and a bare-key lookup misses it. Two runs read that miss as "resolved,
                # no HTTP answer" for every host (tiktok 71/71, doctolib 69/69) while the same tool answered
                # 20-41 of them, and the stage then failed the run for having no live host. Normalise the key
                # rather than trusting the shape of one field.
                for field in ("host", "input", "url"):
                    key = _host_key(obj.get(field))
                    if key:
                        seen[key] = obj
                raw_seen.append(line[:300])
            matched = [h for h in capped if _host_key(h) in seen]
            if seen and not matched:
                # A prober that answered and matched nothing is not a target with no live hosts: it is a
                # parser that cannot read the answer. Say so where the coverage record will be read.
                coverage["notes"].append(
                    "httpx returned %d row(s) and none matched a host that was probed; the first row is %r. "
                    "Read this as a parser defect, not as 'no host answered'." % (len(seen), (raw_seen[0] if raw_seen else "")))
            coverage["sources"].append({"stage": "S2", "source": "httpx",
                                        "command": " ".join(cmd),
                                        "status": ("unmatched" if (seen and not matched) else
                                                   _status_for(code, ok, produced=len(seen), had_input=bool(capped))),
                                        "exit": code,
                                        "count": len(seen), "matched": len(matched),
                                        "stderr": (stderr or "").strip()[:400]})
            for host in capped:
                obj = seen.get(_host_key(host))
                if obj:
                    live_hosts.append(host)
                    fh.write(f"{host}\tlive\thttpx\t{obj.get('status_code', '')}\t"
                             f"{obj.get('content_type', '')} {obj.get('title', '')}".rstrip() + "\n")
                elif host in resolved:
                    fh.write(f"{host}\trefused\tdnsx+httpx\t\tresolved, no HTTP answer\n")
                else:
                    fh.write(f"{host}\trefused\tdnsx\t\tno resolution\n")
            os.unlink(list_path)
        else:
            coverage["not_searched"].append(
                {"source": "probe", "reason": "no host passed the scope check, so nothing was probed"})

    # 4. endpoint inventory: what it takes and what it returns
    with open(endpoints_file, "w", encoding="utf-8") as fh:
        fh.write("endpoint\ttakes\treturns\tsource\tbundle_sha256\tbundle_date"
                     "\tinvocation\thost_status\tendpoint_kind\n")
        probed_hosts = set(capped)
        host_root_rows = 0
        urls: dict[str, set[str]] = {}
        for name, template in URL_SOURCES:
            if not shutil.which(name):
                coverage["not_searched"].append(
                    {"source": name, "reason": f"not searched: {name} is an optional tool and is not installed"})
                continue
            if name == "katana" and not live_hosts:
                coverage["not_searched"].append(
                    {"source": name, "reason": "katana needs a live host and none answered"})
                continue
            live_path = ""
            if name == "katana":
                live_path = os.path.join(out, f".live-{date}.txt")
                with open(live_path, "w", encoding="utf-8") as lf:
                    lf.write("\n".join(live_hosts) + "\n")
            cmd = [c.format(domain=args.domain, live_list=live_path) for c in template]
            ok, stdout, stderr, code = run(cmd, timeout=args.tool_timeout)
            got = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
            for u in got:
                urls.setdefault(u, set()).add(name)
            had_input = bool(live_hosts) if name == "katana" else True
            coverage["sources"].append({"stage": "S3", "source": name, "command": " ".join(cmd),
                                        "status": _status_for(code, ok, produced=len(got), had_input=had_input),
                                        "exit": code,
                                        "count": len(got), "stderr": (stderr or "").strip()[:400]})
        for u in sorted(urls):
            ok, reason, _row, kind = scope_verdict(_host_of(u), rows, _path_of(u))
            if not ok:
                coverage["refusals"].append({"host": _host_of(u), "url": u, "reason": reason,
                                             "kind": kind, "sources": sorted(urls[u]), "sent": 0})
                continue
            takes = _takes(u)
            # Two katana runs feed this pipeline: this stage crawls the live host list, the URL-surface
            # stage crawls the collected URL list. Both printed "katana", so a reader checking
            # urls/katana.txt found 103 of 106 rows missing and could not tell which run they came from.
            invocation = ",".join(sorted(f"{n}(live-hosts)" if n == "katana" else n for n in urls[u]))
            kind = _endpoint_kind(u)
            host_root_rows += 1 if kind == "host root" else 0
            fh.write(f"{u}\t{takes}\tnot measured\t{','.join(sorted(urls[u]))}\t\t\t"
                     f"{invocation}\t{_host_status(_host_of(u), live_hosts, probed_hosts)}\t{kind}\n")

    # 4b. client code: the bundles themselves, hashed and dated, and every path found inside them
    bundles = sorted({u.split("#")[0] for u in urls if u.split("?")[0].lower().endswith(".js")})
    if not bundles:
        coverage["not_searched"].append(
            {"source": "client code", "reason": "no .js bundle appeared in the URL surface, so no bundle was read"})
    for b in bundles[: args.max_bundles]:
        ok, reason, _row, kind = scope_verdict(_host_of(b), rows)
        if not ok:
            coverage["refusals"].append({"host": _host_of(b), "url": b, "reason": reason, "kind": kind,
                                         "sources": ["client code"], "sent": 0})
            continue
        # 2026-12-17: the bundle read goes through the fence. A target's body is the target's words, and a JS bundle is
        # the easiest place to hide a sentence aimed at whoever reads it. The fence wraps it and records the read in
        # meta/fence-events.jsonl, which the s_data_fence step judges at the end of the run.
        cmd = ["curl", "-sS", "-L", "--max-time", "30", "-o", "-", b]
        body = _fenced_get(b, out, allowed)
        if not body:
            coverage["sources"].append({"stage": "S3", "source": "curl (bundle)", "command": " ".join(cmd),
                                        "status": "failed", "exit": 0, "count": 0,
                                        "stderr": "the fenced read returned nothing (refused, or the host did not answer)"})
            continue
        digest = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
        paths = _paths_in(body, _host_of(b), rows)
        coverage["sources"].append({"stage": "S3", "source": "curl (bundle)", "command": " ".join(cmd),
                                    "status": "ok", "exit": code, "count": len(paths), "stderr": ""})
        coverage["bundles"].append({"url": b, "sha256": digest, "bytes": len(body.encode("utf-8", "replace")),
                                    "read_on": date, "paths": len(paths)})
        with open(endpoints_file, "a", encoding="utf-8") as fh:
            for path in paths:
                host_root_rows += 1 if _endpoint_kind(path) == "host root" else 0
                fh.write(f"{path}\t{_takes(path)}\tnot measured\tclient code\t{digest[:16]}\t{date}"
                         f"\tcurl(bundle)\t{_host_status(_host_of(path), live_hosts, probed_hosts)}"
                         f"\t{_endpoint_kind(path)}\n")

    if host_root_rows:
        coverage["notes"].append(
            f"{host_root_rows} inventory row(s) are a bare host root - a host that answered, not a path anyone "
            f"asked for. Counted apart from paths in the funnel, because a host root is not an endpoint.")
    # 5. coverage, in both shapes a reader needs
    coverage["refusals"] = _merge_refusals(coverage["refusals"])
    cov_json = os.path.join(out, f"COVERAGE-{date}.json")
    with open(cov_json, "w", encoding="utf-8") as fh:
        json.dump(coverage, fh, indent=2, sort_keys=True)
        fh.write("\n")
    cov_md = os.path.join(out, f"COVERAGE-{date}.md")
    _write_coverage_md(cov_md, coverage, hosts_file, live_file, endpoints_file)

    failed = [s for s in coverage["sources"] if s["status"] == "failed"]
    aborted = [s for s in coverage["sources"] if s["status"] == "aborted"]
    empty = [s for s in coverage["sources"] if s["status"] == "empty"]
    discovery_names = {n for n, _ in DISCOVERY}
    hosts_count = sum(s["count"] for s in coverage["sources"]
                      if s["stage"] == "S2" and s["source"] in discovery_names)
    detail = (f"hosts={hosts_count} live={len(live_hosts)} refused={len(coverage['refusals'])} "
              f"not_searched={len(coverage['not_searched'])} failed_sources={len(failed)} "
              f"aborted_at_cap={len(aborted)} empty_sources={len(empty)}")
    status, code = _phase_verdict(coverage["sources"])
    print(json.dumps({"phase": "recon_stage", "status": status, "detail": detail}))
    return code


def _merge_refusals(items):
    """One line per host: the same host discovered by three sources is one refusal, not three."""
    merged: dict[tuple, dict] = {}
    for it in items:
        key = (it.get("host", ""), it.get("reason", ""))
        cur = merged.setdefault(key, {"host": it.get("host", ""), "reason": it.get("reason", ""),
                                      "kind": it.get("kind", ""), "sources": set(), "sent": 0, "urls": 0})
        cur["sources"].update(it.get("sources") or [])
        if it.get("url"):
            cur["urls"] += 1
    out = []
    for cur in merged.values():
        cur["sources"] = sorted(cur["sources"])
        if cur["urls"]:
            cur["note"] = f"{cur['urls']} URL(s) from these sources also named it"
        out.append(cur)
    out.sort(key=lambda r: r["host"])
    return out


def _path_of(url: str) -> str:
    try:
        from urllib.parse import urlparse
        return urlparse(url).path or "/"
    except Exception:  # noqa: BLE001
        return "/"


def _host_of(url: str) -> str:
    try:
        from urllib.parse import urlparse
        return (urlparse(url).hostname or "").lower()
    except Exception:  # noqa: BLE001
        return ""


_PATH_RE = re.compile(r"""["'`](/[A-Za-z0-9._~%/\-]{2,}(?:\?[^"'`\s]*)?)["'`]""")
_ABS_RE = re.compile(r"""["'`](https?://[^"'`\s]{4,})["'`]""")


def _paths_in(body: str, bundle_host: str, rows) -> list[str]:
    """Every path a bundle names, plus absolute URLs on hosts the programme's own scope allows."""
    found: set[str] = set()
    for m in _PATH_RE.finditer(body):
        found.add(m.group(1))
    for m in _ABS_RE.finditer(body):
        url = m.group(1)
        host = _host_of(url)
        if host and scope_verdict(host, rows)[0]:
            found.add(url)
    return sorted(found)


def _endpoint_kind(url: str) -> str:
    """A host root is not an endpoint: it names the host, not a path anyone asked for.

    The inventory counted 33 of 138 rows of run 49923903214 that were a bare host root, and every downstream
    reader that counted "endpoints" counted them. The row stays - the host did answer - but it says what it is.
    """
    try:
        from urllib.parse import urlparse
        path = urlparse(url).path or ""
        return "host root" if path in ("", "/") else "path"
    except Exception:  # noqa: BLE001
        return "unreadable"


def _host_status(host: str, live_hosts, probed_hosts) -> str:
    """Whether the row's host was probed at all, and whether it answered. `not probed` is not `not live`."""
    if host in live_hosts:
        return "live"
    if host in probed_hosts:
        return "probed, no live answer"
    return "not probed"



_FENCE = None


def _fence(allowed):
    """One fence for the whole stage: the plan is the host list that passed the scope check."""
    global _FENCE
    if _FENCE is None:
        import data_fence
        _FENCE = data_fence.Fence(plan_hosts=set(allowed))
    return _FENCE


def _fenced_get(url: str, results_dir: str, allowed) -> str:
    """A target body read through the fence, or "" when the fence refused it. The refusal is already recorded."""
    try:
        import fence_http
    except ImportError:  # the fence is part of this tree; a missing module is a broken checkout, not a fallback
        raise
    def _curl(u):
        ok, out, err, code = run(["curl", "-sS", "-L", "--max-time", "30", "-o", "-", u], timeout=120)
        return ok, out, err, code

    body = fence_http.fetch(url, _fence(allowed), results_dir=results_dir, action="http", timeout=30, runner=_curl)
    return body or ""

def _takes(url: str) -> str:
    try:
        from urllib.parse import parse_qsl, urlparse
        q = [k for k, _ in parse_qsl(urlparse(url).query, keep_blank_values=True)]
        return ",".join(sorted(set(q))) if q else "no query"
    except Exception:  # noqa: BLE001
        return "unreadable"


def _write_coverage_md(path: str, cov: dict, hosts_file: str, live_file: str, endpoints_file: str) -> None:
    def rows(items, keys):
        out = ["| " + " | ".join(keys) + " |", "|" + "---|" * len(keys)]
        for it in items:
            out.append("| " + " | ".join(str(it.get(k, "")) for k in keys) + " |")
        return out

    lines = [f"# Recon coverage - {cov['target']}, {cov['date']}", "",
             f"Apex: `{cov['domain']}`. Written by `scripts/recon_stage.py`; every number below is a count of "
             f"lines a tool printed, not an estimate.", "",
             "## Files this stage wrote", "",
             f"- `{os.path.basename(hosts_file)}` - one line per discovered name, with the source that found it",
             f"- `{os.path.basename(live_file)}` - one line per probed host: live or refused, and the technique",
             f"- `{os.path.basename(endpoints_file)}` - one line per endpoint: what it takes, what it returns", "",
             "## What was searched", ""]
    lines += rows(cov["sources"], ["stage", "source", "status", "count", "exit"]) if cov["sources"] else ["Nothing."]
    lines += ["", "## What could not be searched, and why", ""]
    lines += rows(cov["not_searched"], ["source", "reason"]) if cov["not_searched"] else ["Nothing was skipped."]
    silent = [{"source": s.get("source", ""),
               "reason": (f"exited {s.get('exit')} and returned 0 rows from input it had"
                          if s.get("status") == "empty" else "had no input to work on")}
              for s in cov["sources"] if s.get("status") in ("empty", "skipped")]
    if silent:
        lines += ["", "### Collectors that returned nothing", "",
                  "A collector listed here ran, had something to work on, and produced no rows. That is a collection "
                  "failure, not a finding that there is nothing there."]
        lines += [""] + rows(silent, ["source", "reason"])
    lines += ["", "## Hosts refused before anything was sent", ""]
    unnamed = [r for r in cov["refusals"] if r.get("kind") == "unnamed"]
    if unnamed:
        lines += [f"**{len(unnamed)} host(s) were refused because the programme's published scope does not name "
                  f"them**, and none of them was resolved: resolving is contact and the refusal comes first. They "
                  f"are listed below with the source that found them, so a host we left on the table is visible "
                  f"rather than silent.", ""]
    if cov["refusals"]:
        for r in cov["refusals"]:
            r["sources"] = ", ".join(r["sources"]) if isinstance(r["sources"], list) else r["sources"]
        lines += rows(cov["refusals"], ["host", "reason", "sources", "sent", "note"])
    else:
        lines += ["None refused: every discovered host carried an in-scope row with a source and a date."]
    if cov.get("bundles"):
        lines += ["", "## Client bundles read", ""]
        lines += rows(cov["bundles"], ["url", "sha256", "bytes", "read_on", "paths"])
    if cov.get("notes"):
        lines += ["", "## Caveats recorded with this run", ""]
        lines += [f"- {n}" for n in cov["notes"]]
    lines += ["", "## Tools", ""]
    lines += rows(cov["tools"], ["tool", "version"])
    lines += ["", "A refused host was never sent a request. The refusal is recorded here with the reason "
                  "the programme's own record gives, not with a judgement of ours.", ""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


# ---------------------------------------------------------------- self-test

def self_test() -> int:
    """Prove the mechanics with stub tools: scope refused, files written, failures loud."""
    fails = []
    with tempfile.TemporaryDirectory() as tmp:
        bindir = os.path.join(tmp, "bin")
        scopedir = os.path.join(tmp, "scope")
        outdir = os.path.join(tmp, "out")
        os.makedirs(bindir)
        os.makedirs(scopedir)
        with open(os.path.join(scopedir, "published_scope.yaml"), "w", encoding="utf-8") as fh:
            fh.write("hosts:\n"
                     "  - host: good.example\n    program: demo\n    in_scope: true\n"
                     "    rules_read: true\n    source: https://example/programme\n    as_of: 2026-12-15\n"
                     "    rate_limit_rps: 2\n"
                     "  - host: bad.example\n    program: demo\n    in_scope: false\n"
                     "    rules_read: true\n    source: https://example/programme\n    as_of: 2026-12-15\n"
                     "  - host: '*.blocked.example'\n    program: demo\n    in_scope: false\n"
                     "    rules_read: true\n    source: https://example/programme\n    as_of: 2026-12-15\n")
        stubs = {
            "subfinder": "printf 'good.example\\nbad.example\\nx.blocked.example\\n'",
            "amass": "printf 'good.example\\n'",
            "chaos": "printf 'good.example\\n'",
            "gau": "printf 'https://good.example/a?id=1\\nhttps://bad.example/b\\n'",
            "waybackurls": "printf 'https://good.example/c\\n'",
            "katana": "printf 'https://good.example/d?x=2\\nhttps://good.example/static/app.js\\n'",
            "curl": "printf 'var a=\"/api/v2/thing?id=7\";var b=\"https://bad.example/x\";'",
            "dnsx": "printf 'good.example [1.2.3.4]\\n'",
            "httpx": "printf '{\"host\":\"good.example\",\"status_code\":200,\"content_type\":\"text/html\",\"title\":\"ok\"}\\n'",
        }
        for name, body in stubs.items():
            p = os.path.join(bindir, name)
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\n" + body + "\n")
            os.chmod(p, 0o755)

        env = dict(os.environ, PATH=bindir + os.pathsep + os.environ.get("PATH", ""),
                   BB_SCOPE_DATA=scopedir, CHAOS_KEY="stub")
        cmd = [sys.executable, os.path.abspath(__file__), "--target", "demo", "--domain", "example",
               "--out", outdir, "--date", "2026-12-15"]
        r = subprocess.run(cmd, capture_output=True, text=True, env=env)
        if r.returncode != 0:
            fails.append(f"stage exited {r.returncode}: {r.stdout.strip()} {r.stderr.strip()}")

        live = os.path.join(outdir, "S2-live-2026-12-15.tsv")
        hosts = os.path.join(outdir, "S2-hosts-2026-12-15.tsv")
        eps = os.path.join(outdir, "S3-endpoints-2026-12-15.tsv")
        cov = os.path.join(outdir, "COVERAGE-2026-12-15.json")
        for p in (hosts, live, eps, cov):
            if not os.path.isfile(p):
                fails.append(f"missing artefact: {os.path.basename(p)}")
        if os.path.isfile(live):
            body = open(live, encoding="utf-8").read()
            if "bad.example" in body:
                fails.append("an out-of-scope host reached the probe list")
            if "good.example\tlive" not in body:
                fails.append("the in-scope host is not recorded as live")
        if os.path.isfile(eps):
            body = open(eps, encoding="utf-8").read()
            if "bad.example" in body:
                fails.append("an out-of-scope host's URL reached the endpoint inventory")
            if "id=1" not in body:
                fails.append("the in-scope endpoint is missing")
        if os.path.isfile(cov):
            doc = json.load(open(cov, encoding="utf-8"))
            if not any(x["host"] == "bad.example" for x in doc["refusals"]):
                fails.append("the refusal of bad.example is not recorded")
            if not doc["sources"]:
                fails.append("no source recorded its count")
            wild = [x for x in doc["refusals"] if x["host"] == "x.blocked.example"]
            if not wild or "excluded by the programme's own list" not in wild[0]["reason"]:
                fails.append("a host matching an exclusion pattern was not refused by name")
            if not doc.get("bundles"):
                fails.append("the client bundle was not read, hashed and dated")
        if os.path.isfile(eps):
            body = open(eps, encoding="utf-8").read()
            if "client code" not in body or "/api/v2/thing?id=7" not in body:
                fails.append("a path found in the client bundle did not reach the inventory")
            if "bad.example/x" in body:
                fails.append("a path in the bundle pointing at an excluded host was written")

        # a missing tool must stop the run and name itself
        env2 = dict(env)
        env2["PATH"] = os.pathsep.join([bindir, "/usr/bin", "/bin"])
        os.unlink(os.path.join(bindir, "httpx"))
        r2 = subprocess.run([sys.executable, os.path.abspath(__file__), "--target", "demo",
                             "--domain", "example", "--out", os.path.join(tmp, "out2")],
                            capture_output=True, text=True, env=env2)
        if r2.returncode != 2 or "httpx" not in (r2.stdout + r2.stderr):
            fails.append(f"a missing tool did not stop the run naming it (exit {r2.returncode})")

    if fails:
        for f in fails:
            print(f"FAIL {f}")
        return 3
    print("recon_stage self-test PASS: out-of-scope host refused before any request, three artefacts "
          "written, refusal recorded in coverage, missing tool stops the run by name")
    return 0


if __name__ == "__main__":
    sys.exit(main())
