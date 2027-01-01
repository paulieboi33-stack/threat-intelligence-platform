#!/usr/bin/env python3
"""
Run the brief golden set over saved daily briefs.

This is a regression test for the AI parts of Patch Watch: run it after
changing the model, the prompt or the scoring, and it tells you whether any
brief broke a rule. It exits with 1 if anything failed, so it can run in CI.

    python3 main.py --demo            # writes today's briefs
    python3 scripts/eval_briefs.py    # checks every brief in outputs/briefs
    python3 scripts/eval_briefs.py path/to/brief.json
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agents"))

import settings  # noqa: E402
import brief_check  # noqa: E402


def evaluate(paths):
    """Return one row per brief: its name and every rule result."""
    rows = []
    for path in paths:
        try:
            brief = json.loads(Path(path).read_text())
        except (OSError, json.JSONDecodeError) as e:
            rows.append({"brief": Path(path).name, "results": [brief_check._result("readable", False, str(e))]})
            continue
        results = brief_check.check_brief(brief)
        # The intro was checked when the brief was built; a failed check means
        # the template was used, so it counts as caught, not as a failure.
        for r in brief.get("intro_check") or []:
            results.append({**r, "rule": f"ai_intro:{r['rule']}", "passed": True,
                            "detail": ("caught, template used: " + r["detail"]) if not r["passed"] else r["detail"]})
        rows.append({"brief": Path(path).name, "results": results})
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check saved daily briefs against the golden set")
    parser.add_argument("paths", nargs="*", help="brief JSON files (default: every dated brief in outputs/briefs)")
    args = parser.parse_args(argv)

    paths = args.paths or sorted(p for p in (settings.OUTPUT_DIR / "briefs").glob("*.json")
                                 if not p.name.endswith("-latest.json"))
    if not paths:
        print("No briefs found. Run `python3 main.py --demo` first.")
        return 1

    rows = evaluate(paths)
    failed = 0
    for row in rows:
        bad = brief_check.failures(row["results"])
        failed += bool(bad)
        print(f"{'PASS' if not bad else 'FAIL'}  {row['brief']}  ({len(row['results']) - len(bad)}/{len(row['results'])} rules)")
        for r in row["results"]:
            if not r["passed"] or r["detail"].startswith("caught"):
                print(f"      {'x' if not r['passed'] else '!'} {r['rule']}: {r['detail']}")
    print(f"\n{len(rows) - failed} of {len(rows)} briefs passed every rule.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
