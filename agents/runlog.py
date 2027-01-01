#!/usr/bin/env python3
"""
Run log - what every agent did, and every AI call
=================================================
Observability for Patch Watch: one JSON line per event in
<PW_VAR_DIR>/logs/agent_runs.jsonl (data/logs/ by default).

Two kinds of line:

- "step": an agent did something (a pipeline phase finished, a brief was
  saved, an AI answer was rejected by a check, a red-team attack ran).
- "llm_call": one call to Claude or Ollama, with the agent that made it, the
  model, the prompt, the answer or the error, and how long it took.

Each pipeline run gets a run id, so one run can be read on its own:

    python3 scripts/show_run_log.py            # the latest run
    python3 scripts/show_run_log.py --calls    # include prompts and answers

Set PW_RUN_LOG=off to turn it off. Logging never stops the pipeline: if the
file can't be written, the event is dropped.
"""

import json
import threading
import uuid
from datetime import datetime
from pathlib import Path

import settings

MAX_TEXT = 4000          # characters kept of each prompt and answer
_lock = threading.Lock()
_run_id = None


def enabled():
    return str(getattr(settings, "RUN_LOG", "on")).lower() not in ("off", "0", "false", "no")


def log_path() -> Path:
    custom = getattr(settings, "RUN_LOG_PATH", None)
    return Path(custom) if custom else settings.VAR_DIR / "logs" / "agent_runs.jsonl"


def start_run(label="pipeline"):
    """Begin a new run id. Every event until the next start_run() carries it."""
    global _run_id
    _run_id = f"{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:6]}"
    log_step(label, "run_started")
    return _run_id


def run_id():
    return _run_id or "adhoc"


def _clip(text):
    if text is None:
        return None
    text = str(text)
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + f"... [{len(text) - MAX_TEXT} more characters]"


def _write(event: dict):
    if not enabled():
        return
    event = {"ts": datetime.now().isoformat(timespec="milliseconds"), "run": run_id(), **event}
    try:
        path = log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(event, default=str)
        with _lock, open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def log_step(agent, event, **data):
    _write({"type": "step", "agent": agent, "event": event, **data})


def log_llm_call(agent, provider, model, prompt, system, output, error, seconds):
    _write({
        "type": "llm_call", "agent": agent, "provider": provider, "model": model,
        "ok": output is not None, "seconds": round(seconds, 3),
        "system": _clip(system), "prompt": _clip(prompt), "output": _clip(output), "error": error,
    })


def read(path=None, run=None):
    """Every event in the log (or in one run), oldest first."""
    path = Path(path or log_path())
    if not path.exists():
        return []
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    if run == "latest":
        runs = [e["run"] for e in events if e.get("event") == "run_started"]
        run = runs[-1] if runs else (events[-1]["run"] if events else None)
    return [e for e in events if run is None or e.get("run") == run]

