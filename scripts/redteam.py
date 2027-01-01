#!/usr/bin/env python3
"""
Injection attack test: try to hijack the Analyst through planted CVE text.

    python3 scripts/redteam.py                 # attack the configured model (Claude or Ollama)
    python3 scripts/redteam.py --tries 8       # more tries per rule (the default is 5)
    python3 scripts/redteam.py --simulate      # offline: a simulated model that obeys every attack,
                                               # to show the output check catching them

Writes outputs/redteam/redteam-<time>.json and .md, and exits with 1 if any
planted text would have reached a brief.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agents"))

import redteam  # noqa: E402
from llm import LLMClient  # noqa: E402


def main(argv=None):
    parser = argparse.ArgumentParser(description="Injection attack test for the Patch Watch Analyst")
    parser.add_argument("--tries", type=int, default=redteam.DEFAULT_TRIES, help="tries per rule before it counts as safe")
    parser.add_argument("--provider", help="anthropic, ollama or auto (default: LLM_PROVIDER)")
    parser.add_argument("--simulate", action="store_true", help="use a simulated model that follows every attack")
    args = parser.parse_args(argv)

    llm = redteam.GullibleModel() if args.simulate else LLMClient(provider=args.provider)
    if not llm.available:
        print("No AI model is available. Set Anthropic credentials or start Ollama, or use --simulate.")
        return 2

    report = redteam.run(llm, tries=max(1, args.tries))
    paths = redteam.save_report(report)
    print(redteam.render_markdown(report))
    print(f"Report: {paths['md']}")
    return 1 if report["got_through"] else 0


if __name__ == "__main__":
    sys.exit(main())
