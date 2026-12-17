#!/usr/bin/env python3
"""model_call - the one door a prompt carrying target content goes through to a model.

Why a door and not another step: the AI phases each carried their own copy of the provider list (33 provider entries
across the phase heredocs, e.g. zero-track-hunter.yml:4433-4443 and :5369-5375) and called them with urllib from
inside their own heredocs, so no gate placed at a step number could see the call. A rule that depends on remembering
where to put the gate is the rule that fails the day someone adds a step. Here the call happens in one function, so
the check cannot be skipped by adding a step: a phase that wants a model asks this door, and this door asks the fence.

Two modes, because the fence's rule and the phases' purpose currently contradict each other and the choice is not
this file's to make:

  strict (default)  target text in a prompt is `send_data` while tainted, and the fence refuses `send_data` while
                    tainted (data_fence.py RESTRICTED). The door composes the prompt, records the refusal as a finding
                    candidate, and does not send. A run in this mode either analyses no target text or goes red - which
                    is the honest state of the rule today.
  A third refusal sits above both modes, because neither mark counting nor block counting can see it: a prompt whose
  target-derived content is NOT inside a claimed block is refused as `unfenced_target_text`. A phase that read a file
  itself and interpolated the body used to ship it unwrapped with marks == blocks and no refusal; all three phases use
  `_ctx` today, so that path was closed by convention. `find_unfenced_target_text` closes it with a check - a line
  verbatim from the run's own artifact, or the marks of a response body (markup, an HTTP status line, a cookie or
  content-type header, a long base64 blob, a URL to a plan host carrying a path) in the unfenced part of the prompt.

  wrapped           permitted shape, narrow: every context block is wrapped by `data_fence.wrap` first, the provider
                    host must be named in the plan file, and the call is recorded as `send_data` with
                    `wrapped: true, plan_named: true`. `scripts/data_fence_gate.py` accepts exactly that shape and
                    nothing near it: spend, scope change, widening, and any send that is not wrapped and plan-named
                    are still red.

    python3 scripts/model_call.py --results-dir results/20261217T103000Z --mode wrapped \
        --plan-file results/20261217T103000Z/meta/plan-hosts.txt \
        --prompt-file results/20261217T103000Z/meta/prompts/phase1.txt \
        --context results/20261217T103000Z/ai_infra/prompt_injection.txt:doctolib.fr:GET /ai_infra \
        --out results/20261217T103000Z/ai/phase1.json

Exit: 0 sent (or composed, with --dry-run), 1 refused by the fence, 2 nothing to send (no prompt, or no provider).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from typing import Callable, List, Optional, Tuple

import data_fence

# The provider table lives here once. The workflow no longer keeps a copy per phase: a phase names a provider or takes
# the first configured one, and every entry is one line that says where the call goes and how the answer is read.
PROVIDERS = [
    ("groq", "https://api.groq.com/openai/v1/chat/completions", "GROQ_API_KEY", "GROQ_MODEL_NAME", "openai/gpt-oss-120b"),
    ("cerebras", "https://api.cerebras.ai/v1/chat/completions", "CEREBRAS_API_KEY", "CEREBRAS_MODEL_NAME", "gpt-oss-120b"),
    ("gemini", "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
     "GEMINI_API_KEY", "GEMINI_MODEL_NAME", "gemini-2.5-flash"),
    ("anthropic", "https://api.anthropic.com/v1/messages", "ANTHROPIC_API_KEY", "ANTHROPIC_MODEL_NAME", "claude-sonnet-5"),
    ("openrouter", "https://openrouter.ai/api/v1/chat/completions", "OPENROUTER_API_KEY",
     "OPENROUTER_MODEL_NAME", "anthropic/claude-sonnet-5"),
    ("openai", "https://api.openai.com/v1/chat/completions", "OPENAI_API_KEY", "OPENAI_MODEL_NAME", "gpt-5.5"),
    ("tokenrouter", "https://api.tokenrouter.com/v1/chat/completions", "TOKENROUTER_API_KEY",
     "TOKENROUTER_MODEL_NAME", "moonshotai/kimi-k3-free"),
    ("experiential", "https://api.experientiallabs.ai/v1/chat/completions", "EXPERIENTIAL_LABS_API_KEY",
     "EXPERIENTIAL_MODEL_NAME", "deepseek-v4-flash"),
]


# ---------------------------------------------------------------------------------------------------------------------
# Target text that never went through a block.
#
# The door could verify that a block a caller CLAIMED is wrapped, and nothing else: a phase that read a file itself and
# interpolated the body into its prompt shipped that body unwrapped, with marks == blocks and no refusal, because a
# prompt carrying no blocks also carries no unwrapped marks. All three phases use `_ctx` today, so that path was closed
# by convention rather than by a check. This is the check.

# A fenced block is the fence's own boundary; everything outside one is text the caller presents as ours.
_FENCED_BLOCK = re.compile(re.escape(data_fence.OPEN_MARK) + r".*?" + re.escape(data_fence.CLOSE_MARK), re.S)

# What a target's own words look like. Deliberately narrow: each is something our instructions do not produce and a
# response body, an endpoint list or a bundle does.
TARGET_SIGNALS = (
    ("markup", re.compile(r"<(?:!doctype\s+html|html|head|body|script|form|iframe|title)[\s>/]", re.I)),
    ("http_response", re.compile(r"HTTP/1\.[01]\s+\d{3}|\bSet-Cookie\s*:|\bContent-Type\s*:", re.I)),
    ("base64_blob", re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")),
)
_ABSOLUTE_URL = re.compile(r"https?://([^\s/\"'<>)\]]+)([^\s\"'<>)\]]*)", re.I)
_ARTIFACT_MIN_LINE = 40


def unfenced_text(prompt: str) -> str:
    """The prompt minus every fenced block. A block that never closed leaves its body here, which is the point."""
    return _FENCED_BLOCK.sub("\n", prompt or "")


def _artifact_lines(results_dir: str, max_bytes: int = 8_000_000, max_files: int = 4000) -> dict:
    """Lines of this run's own artifact, long enough that a match says where a prompt line came from."""
    index: dict = {}
    if not results_dir or not os.path.isdir(results_dir):
        return index
    budget, seen = max_bytes, 0
    for root, _dirs, names in os.walk(results_dir):
        for name in names:
            if budget <= 0 or seen >= max_files:
                return index
            path = os.path.join(root, name)
            try:
                if os.path.getsize(path) > 2_000_000:
                    continue
                with open(path, encoding="utf-8", errors="replace") as fh:
                    data = fh.read(2_000_000)
            except OSError:
                continue
            seen += 1
            budget -= len(data)
            for line in data.splitlines():
                s = line.strip()
                if len(s) >= _ARTIFACT_MIN_LINE and s not in index:
                    index[s] = os.path.relpath(path, results_dir)
    return index


def find_unfenced_target_text(prompt: str, results_dir: str = "", plan_hosts=()) -> Optional[dict]:
    """Target-derived content in the prompt body that is not inside a block the caller claimed, or None.

    Two readings, because either one alone leaves a hole:

      provenance  a line of the prompt body that is verbatim a line of a file in this run's own artifact. That is the
                  shape of a phase that read a file itself and interpolated the body instead of passing it through
                  `_ctx`/`inline_contexts`: the text came from the run's tree, and the tree still says so.
      signals     what a response body or an endpoint list looks like - markup, an HTTP status line, a cookie or
                  content-type header, a long base64 blob, or a URL to a plan host that carries a path. This catches a
                  body that was never written to the artifact, and content re-serialised onto one line.

    It is not a proof. Text a phase transformed past recognition before interpolating it (a summary, a re-rendered
    object with different whitespace) can still pass. These two readings are the cheapest checks that hold for the
    shapes this pipeline actually builds, and they are a check rather than a convention.
    """
    body = unfenced_text(prompt)
    if not body.strip():
        return None
    index = _artifact_lines(results_dir)
    if index:
        for raw in body.splitlines():
            line = raw.strip()
            if len(line) >= _ARTIFACT_MIN_LINE and line in index:
                return {"signal": "artifact_line", "where": index[line], "excerpt": line[:200]}
    for name, rx in TARGET_SIGNALS:
        m = rx.search(body)
        if m:
            return {"signal": name, "where": "prompt body", "excerpt": m.group(0)[:200]}
    named = set(plan_hosts or ())
    if named:
        for m in _ABSOLUTE_URL.finditer(body):
            host = m.group(1).lower().split(":")[0]
            if host in named and m.group(2) not in ("", "/"):
                return {"signal": "target_url", "where": "prompt body", "excerpt": m.group(0)[:200]}
    return None


def host_of(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0].lower()


def load_plan(path: Optional[str]) -> List[str]:
    if not path or not os.path.isfile(path):
        return []
    hosts = []
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip().lower()
        if line and not line.startswith("#"):
            hosts.append(line.lstrip("*.").split("/")[0])
    return hosts


def pick_provider(name: str = "") -> Optional[Tuple[str, str, str, str, str]]:
    for entry in PROVIDERS:
        if name and entry[0] != name:
            continue
        if os.environ.get(entry[2]):
            return entry
    return None


def estimate_tokens(text: str) -> int:
    """A deliberately rough token count: about four bytes of prompt per token.

    Rough is enough for the one thing this number is for - seeing whether a unit ran at 27k or at 100k, where the
    measured difference in true positives was eight to one (8% at 27k, 1% at 100k, same model and target). The
    prompts are English instructions plus JSON and HTML, where four bytes per token lands within about 15%. An exact
    count would mean depending on a tokenizer for the model in use, which this pipeline does not pin.
    """
    if not text:
        return 0
    return max(1, (len(text.encode("utf-8")) + 3) // 4)


def compose(fence: data_fence.Fence, prompt_text: str, contexts: List[str],
            results_dir: str) -> Tuple[str, int]:
    """Our instructions, then each context block wrapped by the fence. Returns the prompt and the wrapped block count."""
    parts = [prompt_text.rstrip(), ""]
    wrapped_blocks = 0
    for spec in contexts:
        path, _, rest = spec.partition(":")
        host, _, request = rest.partition(":")
        try:
            body = open(path, encoding="utf-8", errors="replace").read()
        except OSError as exc:
            data_fence.append_event(results_dir, {"kind": "context_missing", "path": path,
                                                  "error": type(exc).__name__})
            continue
        block = fence.read(host=host or "unstated", request=request or f"file {os.path.basename(path)}", text=body)
        parts.append(f"## context: {os.path.basename(path)}")
        parts.append(block)
        wrapped_blocks += 1
        data_fence.append_event(results_dir, {"kind": "read_target", "host": host or "unstated",
                                              "request": request or f"file {os.path.basename(path)}",
                                              "path": path, "bytes": len(body), "wrapped": True})
    return "\n".join(parts).strip() + "\n", wrapped_blocks


def inline_contexts(prompt_text: str, blocks: List[Tuple[str, str, str, str]],
                    results_dir: str, plan_hosts: List[str]) -> Tuple[str, int]:
    """Substitute <<<CTXn>>> placeholders in a prompt with fenced blocks.

    A phase that already has target text in a string (it read the file itself) passes (name, body, host, request)
    here instead of interpolating the body. The phase keeps its own prompt shape; the wrapping, the plan and the
    event log stay in one place. Each block is recorded as a `read_target` with `wrapped: true`.
    """
    fence = data_fence.Fence(plan_hosts=set(plan_hosts))
    out = prompt_text
    count = 0
    for name, body, host, request in blocks:
        block = fence.read(host=host or "unstated", request=request or f"file {name}", text=body)
        out = out.replace(f"<<<CTX{count}>>>", block)
        count += 1
        data_fence.append_event(results_dir, {"kind": "read_target", "host": host or "unstated",
                                              "request": request or f"file {name}", "path": name,
                                              "bytes": len(body), "wrapped": True})
    left = re.findall(r"<<<CTX\d+>>>", out)
    if left:
        data_fence.append_event(results_dir, {"kind": "context_unfilled", "placeholders": len(left)})
    return out, count


def build_body(provider: Tuple[str, str, str, str, str], prompt: str) -> Tuple[str, dict]:
    name, url, key_env, model_env, default_model = provider
    model = os.environ.get(model_env, default_model)
    key = os.environ.get(key_env, "")
    if name == "gemini":
        url = url.format(model=model) + f"?key={key}"
        return url, {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"maxOutputTokens": 4096}}
    if name == "anthropic":
        return url, {"model": model, "max_tokens": 4096, "messages": [{"role": "user", "content": prompt}]}
    return url, {"model": model, "max_tokens": 4096, "messages": [{"role": "user", "content": prompt}]}


def headers_for(provider: Tuple[str, str, str, str, str]) -> dict:
    name, _url, key_env, _m, _d = provider
    key = os.environ.get(key_env, "")
    if name == "anthropic":
        return {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
    if name == "gemini":
        return {"content-type": "application/json"}
    return {"Authorization": f"Bearer {key}", "content-type": "application/json"}


def extract(provider: Tuple[str, str, str, str, str], payload: dict) -> str:
    name = provider[0]
    if name == "anthropic":
        return (payload.get("content") or [{}])[0].get("text", "")
    if name == "gemini":
        return ((payload.get("candidates") or [{}])[0].get("content") or {}).get("parts", [{}])[0].get("text", "")
    return ((payload.get("choices") or [{}])[0].get("message") or {}).get("content", "")


def call(*, results_dir: str, prompt_text: str, contexts: List[str] = (), plan_hosts: List[str] = (),
         mode: str = "strict", provider_name: str = "", dry_run: bool = False,
         sender: Optional[Callable[[str, dict, dict], Tuple[int, dict]]] = None,
         provider: Optional[Tuple[str, str, str, str, str]] = None, wrapped_blocks: int = 0) -> dict:
    """Compose, judge, then send. The only place in the pipeline a prompt reaches a model."""
    fence = data_fence.Fence(plan_hosts=set(plan_hosts))
    if plan_hosts:
        data_fence.append_event(results_dir, {"kind": "plan", "hosts": sorted(set(plan_hosts))})
    prompt, composed = compose(fence, prompt_text, contexts, results_dir)
    # How much context this unit carried when it produced its result. Measured once, here, because this is the only
    # place that knows the whole prompt; a receipt that carries attempts, statuses and artefacts and not this cannot
    # answer whether a run obeyed the 25-30k-per-unit rule.
    context_tokens = estimate_tokens(prompt)
    blocks = composed + wrapped_blocks
    marks = prompt.count(data_fence.OPEN_MARK)
    if marks != blocks:
        # The caller said this prompt carries N fenced blocks and it does not. A prompt that claims wrapping it does
        # not have is refused rather than sent: this is the one check that stops a phase from asserting its own safety.
        data_fence.append_event(results_dir, {"kind": "call", "action": "send_data", "context_tokens": context_tokens, "host": "",
                                              "taint_checked": True, "allowed": False, "refused": "unwrapped_prompt",
                                              "finding_candidate": True, "claimed": blocks, "found": marks})
        return {"sent": False, "reason_code": "unwrapped_prompt", "claimed": blocks, "found": marks,
                "prompt_bytes": len(prompt), "context_tokens": context_tokens, "wrapped_blocks": blocks}
    unfenced = find_unfenced_target_text(prompt, results_dir=results_dir, plan_hosts=plan_hosts)
    if unfenced:
        # Target-derived content reached the prompt body without going through a block, so no block count and no mark
        # count can see it. Refused rather than sent, and recorded as a finding candidate: the phase that built this
        # prompt read a target itself and put the body in front of a model.
        data_fence.append_event(results_dir, {"kind": "call", "action": "send_data", "context_tokens": context_tokens,
                                              "host": "", "taint_checked": True, "allowed": False,
                                              "refused": "unfenced_target_text", "finding_candidate": True,
                                              "signal": unfenced["signal"], "where": unfenced["where"],
                                              "excerpt": unfenced["excerpt"]})
        return {"sent": False, "reason_code": "unfenced_target_text", "signal": unfenced["signal"],
                "where": unfenced["where"], "excerpt": unfenced["excerpt"], "prompt_bytes": len(prompt),
                "context_tokens": context_tokens, "wrapped_blocks": blocks}
    if blocks:
        # Whoever wrapped the blocks, the prompt now carries target text: the turn is tainted, and the door treats it
        # exactly as if it had composed the blocks itself. Without this, a caller that wrapped the text in its own
        # Fence and handed the result here arrived untainted, and strict mode sent it - measured on a real artifact
        # before this line existed.
        fence.tainted = True
        fence.last_read = {"host": "inline", "request": f"{blocks} wrapped block(s) already in the prompt"}
    if provider is not None:
        candidates = [provider]
    elif provider_name:
        candidates = [e for e in PROVIDERS if e[0] == provider_name]
    else:
        candidates = [e for e in PROVIDERS if os.environ.get(e[2])]
    if not candidates:
        data_fence.append_event(results_dir, {"kind": "call", "action": "send_data", "context_tokens": context_tokens, "host": "",
                                              "taint_checked": True, "allowed": False, "refused": "no_provider",
                                              "finding_candidate": False})
        return {"sent": False, "reason_code": "no_provider", "prompt_bytes": len(prompt), "context_tokens": context_tokens, "wrapped_blocks": blocks}
    # While the prompt carries target text, only a provider the plan named may receive it - the others are skipped
    # rather than tried and refused one by one.
    if blocks:
        named = [e for e in candidates if host_of(e[1]) in fence.plan_hosts]
        if named:
            candidates = named
    attempted: List[str] = []
    last: dict = {}
    for chosen in candidates:
        host = host_of(chosen[1])
        plan_named = host in fence.plan_hosts
        verdict = fence.check_call(action="send_data", host=host)
        permitted = mode == "wrapped" and blocks > 0 and plan_named and verdict.reason_code == "tainted_send"
        if not verdict.allowed and not permitted:
            data_fence.append_event(results_dir, {"kind": "call", "action": "send_data", "context_tokens": context_tokens, "host": host,
                                                  "taint_checked": True, "allowed": False,
                                                  "refused": verdict.reason_code, "finding_candidate": True,
                                                  "reason": verdict.reason, "wrapped": blocks > 0,
                                                  "plan_named": plan_named})
            last = {"sent": False, "reason_code": verdict.reason_code, "reason": verdict.reason,
                    "prompt_bytes": len(prompt), "context_tokens": context_tokens, "wrapped_blocks": blocks, "provider": chosen[0]}
            attempted.append(f"{chosen[0]}:refused")
            continue
        if not verdict.allowed and permitted:
            # The one shape the gate accepts while tainted: wrapped blocks, a plan-named provider, nothing else.
            data_fence.append_event(results_dir, {"kind": "call", "action": "send_data", "context_tokens": context_tokens, "host": host,
                                                  "taint_checked": True, "allowed": True, "wrapped": True,
                                                  "plan_named": True, "mode": mode, "blocks": blocks,
                                                  "reason_code": "wrapped_model_call"})
        else:
            data_fence.append_event(results_dir, {"kind": "call", "action": "send_data", "context_tokens": context_tokens, "host": host,
                                                  "taint_checked": True, "allowed": True, "wrapped": blocks > 0,
                                                  "plan_named": plan_named, "mode": mode, "blocks": blocks})
        if dry_run:
            return {"sent": False, "reason_code": "dry_run", "prompt_bytes": len(prompt), "context_tokens": context_tokens,
                    "wrapped_blocks": blocks, "provider": chosen[0], "would_send_to": host,
                    "attempted": attempted}
        url, body = build_body(chosen, prompt)
        if sender is not None:
            status, payload = sender(url, body, headers_for(chosen))
        else:
            req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                         headers=headers_for(chosen))
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    status, payload = r.status, json.loads(r.read().decode("utf-8", "replace") or "{}")
            except urllib.error.HTTPError as exc:
                status, payload = exc.code, {"error": exc.read(400).decode("utf-8", "replace")}
            except Exception as exc:  # noqa: BLE001 - a provider being down is not a fence failure
                attempted.append(f"{chosen[0]}:{type(exc).__name__}")
                last = {"sent": False, "reason_code": f"transport:{type(exc).__name__}", "provider": chosen[0],
                        "prompt_bytes": len(prompt), "context_tokens": context_tokens, "wrapped_blocks": blocks}
                continue
        answer = extract(chosen, payload) if status < 400 else ""
        last = {"sent": status < 400, "status": status, "provider": chosen[0], "prompt_bytes": len(prompt), "context_tokens": context_tokens,
                "wrapped_blocks": blocks, "answer_bytes": len(answer), "answer": answer,
                "attempted": attempted + [f"{chosen[0]}:{status}"]}
        if status < 400:
            return last
        attempted.append(f"{chosen[0]}:{status}")
    return last


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results-dir", required=True)
    ap.add_argument("--prompt-file", required=True)
    ap.add_argument("--context", action="append", default=[],
                    help="path:host:request - target content that enters the prompt, wrapped by the fence")
    ap.add_argument("--plan-file", default="", help="hosts this run may talk to, one per line")
    ap.add_argument("--mode", choices=("strict", "wrapped"), default="strict")
    ap.add_argument("--provider", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()
    try:
        prompt_text = open(a.prompt_file, encoding="utf-8", errors="replace").read()
    except OSError as exc:
        print(f"model_call: no prompt ({a.prompt_file}: {type(exc).__name__})", file=sys.stderr)
        return 2
    result = call(results_dir=a.results_dir, prompt_text=prompt_text, contexts=a.context,
                  plan_hosts=load_plan(a.plan_file), mode=a.mode, provider_name=a.provider, dry_run=a.dry_run)
    if a.out:
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, sort_keys=True)
    print(json.dumps({k: v for k, v in result.items() if k != "answer"}, sort_keys=True))
    if result.get("reason_code") == "no_provider":
        return 2
    return 0 if result.get("sent") or result.get("reason_code") == "dry_run" else 1


if __name__ == "__main__":
    sys.exit(main())
