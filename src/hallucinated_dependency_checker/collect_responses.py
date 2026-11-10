#!/usr/bin/env python3
"""Collect unmodified LLM responses to the prompts in data/prompts.jsonl.

Collection routes, all writing the same JSONL format:

1. API -- OpenAI or Claude, via the providers' official SDKs (optional
   dependencies used only by this script; the detector stays standard-library only).
   Keep your key in your own terminal, never in a file in this repository.

     PowerShell:
       pip install openai                 # or: pip install anthropic
       $env:OPENAI_API_KEY = "sk-..."     # or: $env:ANTHROPIC_API_KEY = "..."
       python collect_responses.py list-models --provider openai
       python collect_responses.py api --provider openai --model <model> --runs 3 --limit 3   # trial
       python collect_responses.py api --provider openai --model <model> --runs 3             # full

2. Manual (any chatbot web UI -- ChatGPT, Gemini, Claude.ai, Copilot ...):

       python collect_responses.py export-prompts            # writes data/manual/PROMPTS.md
       # paste each answer, unedited, into data/manual/<prompt_id>__<model-label>__r<run>.md
       python collect_responses.py import --dir data/manual

Every record keeps the exact prompt, the full response text, the requested and
the actual model, the run number, token usage and a UTC timestamp. Existing
(prompt, model, run) records are skipped, so an interrupted run can be resumed
by re-running the same command.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

PROMPTS = Path("data/prompts.jsonl")
RESPONSES = Path("data/responses.jsonl")
MANUAL_NAME_RE = re.compile(r"^(?P<prompt>P\d+)__(?P<model>[\w.\-]+)__r(?P<run>\d+)\.(md|txt)$")

# USD per million tokens (input, output) for the cost summary. Only models whose
# prices are known to this script are listed; others report token counts only.
PRICES = {"claude-opus-5-5": (4.00, 20.00), "claude-sonnet-5-5": (2.00, 10.00), "claude-haiku-5-5": (0.10, 0.50)}


def load_prompts(path: Path = PROMPTS) -> list[dict]:
    with path.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def response_id(prompt_id: str, model: str, run: int) -> str:
    return f"{prompt_id}__{model}__r{run}"


def existing_ids(path: Path) -> set[str]:
    if not path.exists():
        return set()
    with path.open(encoding="utf-8") as handle:
        return {json.loads(line)["response_id"] for line in handle if line.strip()}


def append_record(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class FatalAPIError(Exception):
    """Errors that will not fix themselves (bad key, unknown model): stop the run."""


# ---------------------------------------------------------------------------
# Provider back-ends. Each returns (sdk_module, call) where call(model, prompt,
# max_tokens) -> dict(text, response_model, stop_reason, request_id, input_tokens, output_tokens).
# Both official SDKs expose the same exception class names.
# ---------------------------------------------------------------------------
def anthropic_backend():
    import anthropic
    client = anthropic.Anthropic(max_retries=4)  # reads ANTHROPIC_API_KEY; retries 429/5xx itself

    def call(model: str, prompt: str, max_tokens: int | None) -> dict:
        message = client.messages.create(
            model=model,
            max_tokens=max_tokens or 16000,
            messages=[{"role": "user", "content": prompt}],
        )
        return {
            "text": "".join(block.text for block in message.content if block.type == "text"),
            "response_model": message.model, "stop_reason": message.stop_reason,
            "request_id": getattr(message, "_request_id", "") or "",
            "input_tokens": message.usage.input_tokens, "output_tokens": message.usage.output_tokens,
        }
    return anthropic, call


def openai_backend():
    import openai
    client = openai.OpenAI(max_retries=4)  # reads OPENAI_API_KEY; retries 429/5xx itself

    def call(model: str, prompt: str, max_tokens: int | None) -> dict:
        kwargs = {"max_completion_tokens": max_tokens} if max_tokens else {}
        completion = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": prompt}],
            **kwargs,
        )
        choice = completion.choices[0]
        usage = completion.usage
        return {
            "text": choice.message.content or "",
            "response_model": completion.model, "stop_reason": choice.finish_reason,
            "request_id": getattr(completion, "_request_id", "") or completion.id,
            "input_tokens": getattr(usage, "prompt_tokens", 0) or 0,
            "output_tokens": getattr(usage, "completion_tokens", 0) or 0,
        }
    return openai, call


BACKENDS = {"anthropic": anthropic_backend, "openai": openai_backend}


KEY_VARS = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}


def load_backend(provider: str):
    key_var = KEY_VARS[provider]
    if not os.environ.get(key_var):
        print(f"{key_var} is not set in this terminal. In PowerShell run:\n"
              f'  $env:{key_var} = "<your key>"\n'
              "then run this command again in the same window.", file=sys.stderr)
        return None, None
    try:
        return BACKENDS[provider]()
    except ImportError:
        print(f"The {provider} route needs its official SDK: pip install {provider}", file=sys.stderr)
        return None, None


def list_models(provider: str) -> int:
    sdk, _ = load_backend(provider)
    if sdk is None:
        return 2
    client = sdk.OpenAI() if provider == "openai" else sdk.Anthropic()
    try:
        ids = sorted(m.id for m in client.models.list())
    except sdk.AuthenticationError:
        key = "OPENAI_API_KEY" if provider == "openai" else "ANTHROPIC_API_KEY"
        print(f"Authentication failed: set {key} in this terminal", file=sys.stderr)
        return 2
    except sdk.APIConnectionError:
        print("Network error while listing models", file=sys.stderr)
        return 2
    print("\n".join(ids))
    return 0


def collect_api(provider: str, models: list[str], runs: int, out: Path, max_tokens: int | None,
                limit: int | None, workers: int = 4) -> int:
    sdk, call = load_backend(provider)
    if sdk is None:
        return 2
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from threading import Lock

    prompts = load_prompts()[:limit] if limit else load_prompts()
    done = existing_ids(out)
    jobs = [(model, run, prompt) for model in models for run in range(1, runs + 1) for prompt in prompts
            if response_id(prompt["id"], model, run) not in done]
    print(f"{len(jobs)} requests to make ({len(done)} already in {out}), {workers} in parallel", flush=True)
    lock = Lock()
    usage_totals: dict[str, list[int]] = {}

    def one(model: str, run: int, prompt: dict) -> str:
        rid = response_id(prompt["id"], model, run)
        # Deliberately no system prompt and no fallback models: the dataset must
        # record what THIS model says to a plain user request.
        try:
            result = call(model, prompt["prompt"], max_tokens)
        except sdk.AuthenticationError as exc:
            raise FatalAPIError("Authentication failed: check the API key set in this terminal") from exc
        except sdk.PermissionDeniedError as exc:
            raise FatalAPIError(f"API key not allowed to use {model}") from exc
        except sdk.NotFoundError as exc:
            raise FatalAPIError(f"Model not found: {model} (see: list-models)") from exc
        except sdk.RateLimitError as exc:
            if "quota" in str(exc).lower():
                raise FatalAPIError("Out of API credit/quota on this key") from exc
            return f"{rid}: still rate limited after retries; skipped (rerun to fill gaps)"
        except sdk.APIStatusError as exc:
            if exc.status_code == 400:
                raise FatalAPIError(f"Request rejected for {model}: {exc.message}") from exc
            return f"{rid}: API error {exc.status_code}; skipped (rerun to fill gaps)"
        except sdk.APIConnectionError:
            return f"{rid}: network error; skipped (rerun to fill gaps)"
        record = {
            "response_id": rid, "prompt_id": prompt["id"], "domain": prompt.get("domain", ""),
            "prompt": prompt["prompt"], "provider": f"{provider}-api", "model": model,
            "response_model": result["response_model"], "run": run, "collected_at_utc": now_iso(),
            "stop_reason": result["stop_reason"], "request_id": result["request_id"],
            "usage": {"input_tokens": result["input_tokens"], "output_tokens": result["output_tokens"]},
            "response_text": result["text"],
        }
        with lock:
            append_record(out, record)
            totals = usage_totals.setdefault(model, [0, 0, 0])
            totals[0] += result["input_tokens"]
            totals[1] += result["output_tokens"]
            totals[2] += 1
        return f"collected {rid} ({result['stop_reason']}, {result['output_tokens']} output tokens)"

    status = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(one, *job) for job in jobs]
        try:
            for future in as_completed(futures):
                print(future.result(), flush=True)
        except FatalAPIError as exc:
            print(f"STOPPED: {exc}", file=sys.stderr)
            for f in futures:
                f.cancel()
            status = 2
        except KeyboardInterrupt:
            print("Interrupted; collected responses are saved. Rerun the same command to resume.", file=sys.stderr)
            for f in futures:
                f.cancel()
            status = 130

    total_cost = 0.0
    for model, (tin, tout, count) in usage_totals.items():
        line = f"{model}: {count} responses, {tin} input + {tout} output tokens"
        if model in PRICES:
            price_in, price_out = PRICES[model]
            cost = tin / 1e6 * price_in + tout / 1e6 * price_out
            total_cost += cost
            line += f", about ${cost:.2f}"
        print(line)
    if total_cost:
        print(f"Approximate cost this run: ${total_cost:.2f}")
    print(f"Saved to {out}. Check exact spend in your provider's billing dashboard.")
    return status


def export_prompts(directory: Path) -> int:
    directory.mkdir(parents=True, exist_ok=True)
    lines = ["# Prompts for manual collection", "",
             "Use a NEW chat for every prompt. Paste the prompt exactly as written.",
             "Save the full, unedited answer as `<prompt_id>__<model-label>__r<run>.md` in this folder,",
             "e.g. `P11__chatgpt-web__r1.md`. Record the model/version shown in the UI in the label.", ""]
    for prompt in load_prompts():
        lines += [f"## {prompt['id']} ({prompt.get('domain', '')})", "", prompt["prompt"], ""]
    (directory / "PROMPTS.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {directory / 'PROMPTS.md'}")
    return 0


def import_manual(directory: Path, out: Path) -> int:
    prompts = {p["id"]: p for p in load_prompts()}
    done = existing_ids(out)
    written = skipped = 0
    for path in sorted(directory.glob("*")):
        match = MANUAL_NAME_RE.match(path.name)
        if not match:
            if path.name != "PROMPTS.md" and path.is_file():
                print(f"ignored (name does not match <prompt>__<model>__r<run>.md): {path.name}")
            continue
        pid, model, run = match.group("prompt"), match.group("model"), int(match.group("run"))
        if pid not in prompts:
            print(f"ignored (unknown prompt id {pid}): {path.name}")
            continue
        rid = response_id(pid, model, run)
        if rid in done:
            skipped += 1
            continue
        append_record(out, {
            "response_id": rid, "prompt_id": pid, "domain": prompts[pid].get("domain", ""),
            "prompt": prompts[pid]["prompt"], "provider": "manual", "model": model,
            "response_model": model, "run": run, "collected_at_utc": now_iso(),
            "stop_reason": "", "request_id": "", "usage": {},
            "response_text": path.read_text(encoding="utf-8-sig"),
        })
        written += 1
    print(f"{written} responses imported into {out} ({skipped} already present)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect LLM responses for the G4 dataset")
    sub = parser.add_subparsers(dest="command", required=True)
    api = sub.add_parser("api", help="Collect from an LLM API")
    api.add_argument("--provider", choices=sorted(BACKENDS), default="openai")
    api.add_argument("--model", action="append", required=True, help="Model ID; repeat for several models")
    api.add_argument("--runs", type=int, default=3, help="Repetitions per prompt (hallucinations vary by run)")
    api.add_argument("--max-tokens", type=int, help="Output cap (default: provider default; 16000 for Claude)")
    api.add_argument("--limit", type=int, help="Only the first N prompts (for a trial run)")
    api.add_argument("--workers", type=int, default=4, help="Parallel requests (lower it if you hit rate limits)")
    api.add_argument("--out", type=Path, default=RESPONSES)
    lm = sub.add_parser("list-models", help="Show the model IDs your API key can use")
    lm.add_argument("--provider", choices=sorted(BACKENDS), default="openai")
    exp = sub.add_parser("export-prompts", help="Write prompts for copy-paste collection")
    exp.add_argument("--dir", type=Path, default=Path("data/manual"))
    imp = sub.add_parser("import", help="Import manually saved responses")
    imp.add_argument("--dir", type=Path, default=Path("data/manual"))
    imp.add_argument("--out", type=Path, default=RESPONSES)
    args = parser.parse_args()

    if args.command == "api":
        return collect_api(args.provider, args.model, args.runs, args.out, args.max_tokens, args.limit, args.workers)
    if args.command == "list-models":
        return list_models(args.provider)
    if args.command == "export-prompts":
        return export_prompts(args.dir)
    return import_manual(args.dir, args.out)


if __name__ == "__main__":
    raise SystemExit(main())
