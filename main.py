#!/usr/bin/env python3
"""
Patch Watch - Main Orchestrator
===============================
Runs the agent pipeline:

    Scout (NVD + CISA KEV) -> Prioritizer (CVSS + KEV + EPSS) -> Database
    -> Watchdog (matches your tech stack) -> Analyst (local LLM)
    -> MITRE Mapper -> Reporter -> Briefer (one daily brief per business) -> Alerter

Usage:
    python3 main.py            # live run against NVD and CISA KEV
    python3 main.py --demo     # offline run from the bundled CVE snapshot
    python3 main.py --no-ai    # skip the AI step (Claude or Ollama)
    python3 main.py --email-briefs   # also email each business its brief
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
from prioritizer import prioritize
import briefer
import runlog
from alerter import send_brief_email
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
        if isinstance(t.get("epss"), str):
            t["epss"] = float(t["epss"])
        # In this snapshot, exploit_available came only from the CISA KEV feed
        t["kev"] = bool(t.get("kev", t["exploit_available"]))
        for key in ("affected_cpes", "matched_products"):
            if isinstance(t.get(key), str):
                t[key] = json.loads(t[key])
    return threats


def record_run(demo, count):
    """Note what the last run used, so the web app can say how fresh the data is."""
    info = {"at": datetime.now().isoformat(timespec="minutes"), "mode": "demo" if demo else "live", "count": count}
    if demo:
        try:
            info["snapshot"] = json.loads(settings.DEMO_SNAPSHOT_PATH.read_text()).get("description", "")
        except (OSError, json.JSONDecodeError):
            pass
    try:
        settings.VAR_DIR.mkdir(parents=True, exist_ok=True)
        (settings.VAR_DIR / "last_run.json").write_text(json.dumps(info))
    except OSError:
        pass


class ThreatIntelPipeline:
    """Runs every agent in order and keeps the database in step."""

    def __init__(self, use_ai=True, db_path=None):
        settings.ensure_dirs()
        self.api = ThreatAPI()
        self.db = ThreatDatabase(db_path)
        self.use_ai = use_ai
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
            self.used_snapshot = True
        return threats

    def analyze(self, threats, patch_list=()):
        """Add AI summaries where the local LLM is available, patch list first."""
        if self.analyst and self.analyst.available:
            # Only send CVEs that don't have a full AI analysis yet
            rank = {}
            for i, t in enumerate(patch_list):
                rank.setdefault(t["cve_id"], i)
            ordered = sorted(threats, key=lambda t: rank.get(t["cve_id"], len(rank)))
            todo = [t for t in ordered if not t.get("ai_full_analysis") and not t.get("ai_summary")]
            enriched = self.analyst.analyze_batch(todo, limit=settings.AI_SUMMARY_LIMIT)
            by_id = {t["cve_id"]: t for t in enriched}
            self.analyst.save_analysis_to_db(enriched)
            return [by_id.get(t["cve_id"], t) for t in threats]

        # No LLM: reports fall back to the CVE description
        return threats

    def make_briefs(self, threats, profiles, email=False):
        """One brief per business profile. Returns the saved file paths."""
        from llm import LLMClient
        llm = self.analyst.llm if self.analyst else LLMClient(provider="none")
        saved = []
        for profile in profiles:
            copies = [dict(t) for t in threats]          # matching writes onto each threat
            plist = WatchdogAgent(org_profile=profile).patch_list(copies)
            brief = briefer.build_brief(plist, profile, len(threats), llm=llm)
            paths = briefer.save_brief(brief)
            saved.append(paths)
            console.print(f"[green]✓ Brief for {brief['org_name']}: {brief['headline']} → {paths['html']}[/green]")
            if email:
                send_brief_email(brief, briefer.render_markdown(brief), briefer.render_html(brief),
                                 to=profile.get("email") or None)
        return saved

    def run_pipeline(self, demo=False, email_briefs=False):
        started = datetime.now()
        runlog.start_run("pipeline")
        console.print(Panel(
            "Scout → Prioritizer → Database → Watchdog → Analyst → MITRE → Reporter → Alerter",
            title="🛡️ Patch Watch pipeline",
            border_style="blue",
        ))

        console.print("\n[green]📦 Phase 1: Collection[/green]")
        self.used_snapshot = demo
        threats = self.collect(demo=demo)
        console.print(f"[green]✓ {len(threats)} threats collected[/green]")
        runlog.log_step("scout", "collected", mode="demo" if demo else "live", threats=len(threats))

        console.print("\n[blue]⚖️  Phase 2: Patch priority (CVSS + KEV + EPSS)[/blue]")
        if demo:
            snapshot_epss = {t["cve_id"]: (t["epss"], t.get("epss_percentile")) for t in threats
                             if t.get("epss") is not None}
            prioritize(threats, epss_lookup=snapshot_epss)
        else:
            prioritize(threats)
        with_epss = sum(1 for t in threats if t.get("epss") is not None)
        console.print(f"[green]✓ Scored {len(threats)} CVEs ({with_epss} with EPSS data)[/green]")
        runlog.log_step("prioritizer", "scored", threats=len(threats), with_epss=with_epss)

        # Save first, so later updates have rows to write to
        console.print("\n[blue]💾 Phase 3: Save to database[/blue]")
        self.db.save_threat_batch(threats, source="Demo snapshot" if demo else "API Collection")

        console.print("\n[blue]🐶 Phase 4: Match against your tech stack[/blue]")
        patch_list = self.watchdog.generate_alerts(threats)
        for t in threats:
            self.db.update_fields(t["cve_id"], {"matched_products": t.get("matched_products", []),
                                                "match_type": t.get("match_type", "none")})
        runlog.log_step("watchdog", "matched", in_stack=len(patch_list))

        console.print("\n[blue]🧠 Phase 5: AI analysis[/blue]")
        # Spend the AI budget on what businesses will read first: every profile's urgent items
        profiles = briefer.load_profiles()
        urgent = list(patch_list)
        for profile in profiles:
            for t in WatchdogAgent(org_profile=profile).patch_list([dict(x) for x in threats]):
                if t.get("priority_label") in ("Patch now", "Patch this week"):
                    urgent.append(t)
        urgent.sort(key=lambda t: -(t.get("priority_score") or 0))
        threats = self.analyze(threats, urgent)
        summaries = {t["cve_id"]: t.get("ai_summary") for t in threats}
        for t in patch_list:
            t["ai_summary"] = summaries.get(t["cve_id"]) or t.get("ai_summary")
        runlog.log_step("analyst", "analyzed", with_ai_summary=sum(1 for v in summaries.values() if v))

        console.print("\n[blue]🎯 Phase 6: MITRE ATT&CK mapping[/blue]")
        threats = self.mitre.map_all_threats(threats)
        self.mitre.save_to_db(threats)
        self.mitre.print_summary(threats)
        runlog.log_step("mitre_mapper", "mapped", threats=len(threats))

        console.print("\n[blue]📊 Phase 7: Reports[/blue]")
        profile = self.watchdog.org_profile
        html_path = self.reporter.generate_html_report(threats, patch_list, profile)
        self.reporter.generate_console_report(threats, patch_list)
        self.reporter.generate_markdown_report(threats, patch_list, profile)
        self.patch_list = patch_list
        runlog.log_step("reporter", "reports_written", html=str(html_path))

        console.print("\n[blue]📰 Phase 8: Daily briefs[/blue]")
        self.briefs = self.make_briefs(threats, profiles, email=email_briefs or settings.BRIEF_EMAIL)

        console.print("\n[blue]🗑️  Phase 9: Retention[/blue]")
        removed = self.db.cleanup_old_data(days_to_keep=settings.RETENTION_DAYS)
        console.print(f"[green]✓ Removed {removed} threats older than {settings.RETENTION_DAYS} days[/green]")
        runlog.log_step("database", "retention", removed=removed)

        console.print("\n[blue]📧 Phase 10: Alerts[/blue]")
        alerted = run_alerts()
        console.print(f"[green]✓ {alerted} new 'Patch now' CVE(s) in your stack found for alerting[/green]")

        runlog.log_step("alerter", "alerts_checked", new_patch_now=alerted)
        record_run(self.used_snapshot, len(threats))
        runlog.log_step("pipeline", "run_finished", seconds=round((datetime.now() - started).total_seconds(), 1),
                        threats=len(threats), briefs=len(self.briefs or []))
        console.print(f"\n[green]✓ Done at {datetime.now():%Y-%m-%d %H:%M}. HTML report: {html_path}[/green]")
        return threats


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the Patch Watch agent pipeline")
    parser.add_argument("--demo", action="store_true", help="use the bundled CVE snapshot instead of live feeds")
    parser.add_argument("--no-ai", action="store_true", help="skip the AI step (Claude or Ollama)")
    parser.add_argument("--email-briefs", action="store_true", help="email each business its daily brief")
    args = parser.parse_args(argv)

    pipeline = ThreatIntelPipeline(use_ai=not args.no_ai)
    pipeline.run_pipeline(demo=args.demo, email_briefs=args.email_briefs)


if __name__ == "__main__":
    main()
