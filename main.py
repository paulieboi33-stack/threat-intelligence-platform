#!/usr/bin/env python3
"""
Patch Watch - Main Orchestrator
===============================
Runs the agent pipeline:

    Scout (NVD + CISA KEV) -> Database -> Analyst (local LLM) -> MITRE Mapper
    -> Watchdog (matches your tech stack) -> Reporter -> Alerter

Usage:
    python3 main.py            # live run against NVD and CISA KEV
    python3 main.py --demo     # offline run from the bundled CVE snapshot
    python3 main.py --no-ai    # skip the local LLM step
"""

import argparse
import json
import sys
from datetime import datetime

import settings

# Agents live in ./agents and import each other by module name
sys.path.insert(0, str(settings.AGENTS_DIR))
sys.path.insert(0, str(settings.BASE_DIR))

from rich.console import Console
from rich.panel import Panel

from api_integration import ThreatAPI
from analyst import AnalystAgent
from alerter import run_alerts
from mitre_mapper import MitreMapper
from reporter import ReporterAgent
from watchdog import WatchdogAgent
from data.persistence import ThreatDatabase

console = Console()


def load_demo_snapshot(path=None):
    """Load the bundled snapshot of real CVEs for offline demos."""
    path = path or settings.DEMO_SNAPSHOT_PATH
    with open(path) as f:
        threats = json.load(f)["threats"]
    for t in threats:
        t["exploit_available"] = bool(t.get("exploit_available"))
    return threats


class ThreatIntelPipeline:
    """Runs every agent in order and keeps the database in step."""

    def __init__(self, use_ai=True, db_path=None):
        settings.ensure_dirs()
        self.api = ThreatAPI()
        self.db = ThreatDatabase(db_path)
        self.analyst = AnalystAgent() if use_ai else None
        self.mitre = MitreMapper()
        self.watchdog = WatchdogAgent()
        self.reporter = ReporterAgent()

    def collect(self, demo=False):
        if demo:
            threats = load_demo_snapshot()
            console.print(f"[cyan]📦 Demo mode: loaded {len(threats)} CVEs from the snapshot[/cyan]")
            return threats

        threats = self.api.combine_all_threats()
        if not threats:
            console.print("[yellow]⚠️  No live data (feeds unreachable). Falling back to the demo snapshot.[/yellow]")
            threats = load_demo_snapshot()
        return threats

    def analyze(self, threats):
        """Add AI summaries where the local LLM is available."""
        if self.analyst and self.analyst.available:
            # Only send CVEs that don't have a full AI analysis yet
            todo = [t for t in threats if not t.get("ai_full_analysis")]
            enriched = self.analyst.analyze_batch(todo, limit=20)
            by_id = {t["cve_id"]: t for t in enriched}
            self.analyst.save_analysis_to_db(enriched)
            return [by_id.get(t["cve_id"], t) for t in threats]

        for t in threats:
            if not t.get("ai_summary"):
                t["ai_summary"] = f"CVSS {t.get('cvss_score', 'N/A')} {t.get('severity', '')} vulnerability."
        return threats

    def run_pipeline(self, demo=False):
        console.print(Panel(
            "Scout → Database → Analyst → MITRE → Watchdog → Reporter → Alerter",
            title="🛡️ Patch Watch pipeline",
            border_style="blue",
        ))

        console.print("\n[green]📦 Phase 1: Collection[/green]")
        threats = self.collect(demo=demo)
        console.print(f"[green]✓ {len(threats)} threats collected[/green]")

        # Save first, so the Analyst and MITRE updates have rows to write to
        console.print("\n[blue]💾 Phase 2: Save to database[/blue]")
        self.db.save_threat_batch(threats, source="Demo snapshot" if demo else "API Collection")

        console.print("\n[blue]🧠 Phase 3: AI analysis[/blue]")
        threats = self.analyze(threats)

        console.print("\n[blue]🎯 Phase 4: MITRE ATT&CK mapping[/blue]")
        threats = self.mitre.map_all_threats(threats)
        self.mitre.save_to_db(threats)
        self.mitre.print_summary(threats)

        console.print("\n[blue]🐶 Phase 5: Match against your tech stack[/blue]")
        self.watchdog.generate_alerts(threats)

        console.print("\n[blue]📊 Phase 6: Reports[/blue]")
        html_path = self.reporter.generate_html_report(threats)
        self.reporter.generate_console_report(threats)
        self.reporter.generate_markdown_report(threats)

        console.print("\n[blue]🗑️  Phase 7: Retention[/blue]")
        removed = self.db.cleanup_old_data(days_to_keep=settings.RETENTION_DAYS)
        console.print(f"[green]✓ Removed {removed} threats older than {settings.RETENTION_DAYS} days[/green]")

        console.print("\n[blue]📧 Phase 8: Alerts[/blue]")
        alerted = run_alerts()
        console.print(f"[green]✓ {alerted} new critical threat(s) found for alerting[/green]")

        console.print(f"\n[green]✓ Done at {datetime.now():%Y-%m-%d %H:%M}. HTML report: {html_path}[/green]")
        return threats


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the Patch Watch agent pipeline")
    parser.add_argument("--demo", action="store_true", help="use the bundled CVE snapshot instead of live feeds")
    parser.add_argument("--no-ai", action="store_true", help="skip the local LLM analysis step")
    args = parser.parse_args(argv)

    pipeline = ThreatIntelPipeline(use_ai=not args.no_ai)
    pipeline.run_pipeline(demo=args.demo)


if __name__ == "__main__":
    main()
