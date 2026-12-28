#!/usr/bin/env python3
"""
Refresh the offline demo snapshot from the live feeds.

Pulls recent CVEs from NVD (with CPE product data) and CISA KEV, adds EPSS
scores, keeps any AI summaries the old snapshot already had, and writes
data/demo/threats_snapshot.json. Run it on a machine with internet access
before a demo:

    python3 scripts/refresh_demo_snapshot.py --days 60 --limit 1500
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "agents"))

import settings  # noqa: E402
from api_integration import ThreatAPI  # noqa: E402
from prioritizer import prioritize  # noqa: E402

KEEP = ["source", "cve_id", "title", "description", "cvss_score", "cvss_missing", "severity", "exploit_available",
        "published", "modified", "vuln_status", "affected_cpes", "kev", "kev_due_date", "vendor",
        "product", "epss", "epss_percentile", "ai_summary"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--days", type=int, default=60)
    parser.add_argument("--limit", type=int, default=1500)
    args = parser.parse_args()

    old = {}
    if settings.DEMO_SNAPSHOT_PATH.exists():
        old = {t["cve_id"]: t for t in json.loads(settings.DEMO_SNAPSHOT_PATH.read_text())["threats"]}

    threats = ThreatAPI().combine_all_threats(days=args.days, limit=args.limit)
    if not threats:
        sys.exit("No data from the feeds. The snapshot was left as it was.")
    prioritize(threats)

    for t in threats:
        if not t.get("ai_summary") and old.get(t["cve_id"], {}).get("ai_summary"):
            t["ai_summary"] = old[t["cve_id"]]["ai_summary"]

    snapshot = {
        "description": f"Real CVEs from NVD and CISA KEV, collected {datetime.now():%Y-%m-%d}, "
                       f"covering the previous {args.days} days. For offline demos.",
        "threats": [{k: t.get(k) for k in KEEP} for t in threats],
    }
    settings.DEMO_SNAPSHOT_PATH.parent.mkdir(parents=True, exist_ok=True)
    settings.DEMO_SNAPSHOT_PATH.write_text(json.dumps(snapshot, indent=1))
    print(f"Wrote {len(threats)} CVEs to {settings.DEMO_SNAPSHOT_PATH}")


if __name__ == "__main__":
    main()
