#!/usr/bin/env python3
"""
Show what the agents did in a pipeline run.

    python3 scripts/show_run_log.py             # the latest run, one line per step and AI call
    python3 scripts/show_run_log.py --calls     # also print each prompt and answer
    python3 scripts/show_run_log.py --run ID    # one run by its id
    python3 scripts/show_run_log.py --all       # every run in the log
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agents"))

import runlog  # noqa: E402

SKIP = {"ts", "run", "type", "agent", "event"}


def format_event(e, show_calls=False):
    time = e.get("ts", "")[11:19]
    if e.get("type") == "llm_call":
        status = "ok" if e.get("ok") else f"FAILED ({e.get('error') or 'no answer'})"
        line = f"{time}  {e.get('agent', '?'):<12} AI call  {e.get('provider')}:{e.get('model')}  {e.get('seconds')}s  {status}"
        if show_calls:
            line += f"\n      prompt: {(e.get('prompt') or '')[:600]}\n      answer: {(e.get('output') or '')[:600]}"
        return line
    extra = ", ".join(f"{k}={v}" for k, v in e.items() if k not in SKIP)
    return f"{time}  {e.get('agent', '?'):<12} {e.get('event')}" + (f"  ({extra})" if extra else "")


def summarize(events):
    calls = [e for e in events if e.get("type") == "llm_call"]
    failed = [e for e in calls if not e.get("ok")]
    rejected = [e for e in events if str(e.get("event", "")).endswith("_rejected")]
    seconds = sum(e.get("seconds") or 0 for e in calls)
    return (f"{len(events)} events: {len(calls)} AI calls ({len(failed)} failed, {seconds:.1f}s total), "
            f"{len(rejected)} AI answers rejected by the checks")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Show the Patch Watch run log")
    parser.add_argument("--run", help="a run id (default: the latest run)")
    parser.add_argument("--all", action="store_true", help="every run in the log")
    parser.add_argument("--calls", action="store_true", help="print prompts and answers")
    args = parser.parse_args(argv)

    events = runlog.read(run=None if args.all else (args.run or "latest"))
    if not events:
        print(f"No run log yet at {runlog.log_path()}. Run `python3 main.py --demo` first.")
        return 1
    current = None
    for e in events:
        if e.get("run") != current:
            current = e.get("run")
            print(f"\nRun {current}")
        print(format_event(e, args.calls))
    print("\n" + summarize(events))
    return 0


if __name__ == "__main__":
    sys.exit(main())
