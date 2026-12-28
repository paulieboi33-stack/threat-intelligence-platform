#!/usr/bin/env python3
"""
Watchdog Agent - Your Patch List
================================
Keeps only the CVEs that affect the customer's tech stack (using the
Matcher) and ranks them by the Prioritizer's score.
"""

import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

import settings
from matcher import match_threat

console = Console()

LABEL_ORDER = {"Patch now": 0, "Patch this week": 1, "Plan to patch": 2, "Monitor": 3}


class WatchdogAgent:
    """Target environment alerting agent"""

    DEFAULT_PROFILE = {
        'org_name': 'DemoCorp',
        'tech_stack': ['Apache', 'Linux', 'WordPress', 'MySQL', 'Python'],
        'industry': 'small_business',
        'alert_threshold': 7.5
    }

    def __init__(self, org_profile_path=None, org_profile=None):
        self.org_profile_path = org_profile_path or settings.ORG_PROFILE_PATH
        self.org_profile = org_profile or self._load_org_profile()

    def _load_org_profile(self):
        """Load organization profile, falling back to the demo profile"""
        try:
            with open(self.org_profile_path, 'r') as f:
                return json.load(f)
        except (OSError, json.JSONDecodeError):
            return dict(self.DEFAULT_PROFILE)

    @property
    def tech_stack(self):
        return self.org_profile.get('tech_stack', [])

    def assess_threat_relevance(self, threat):
        """Does this CVE affect something in our tech stack?"""
        result = match_threat(threat, self.tech_stack, self.org_profile.get('wordpress_plugins'))
        if result.is_match:
            how = {"exact": "NVD product data", "kev": "CISA KEV product",
                   "keyword": "description mentions it"}[result.match_type]
            reason = f"Affects: {', '.join(result.matched)} ({how})"
        else:
            reason = "No match to tech stack"
        return {
            'is_relevant': result.is_match,
            'relevant_products': result.matched,
            'match_type': result.match_type,
            'reason': reason,
        }

    def patch_list(self, threats):
        """CVEs that affect our stack, most urgent first. Adds match fields to each threat."""
        hits = []
        for threat in threats:
            assessment = self.assess_threat_relevance(threat)
            threat['matched_products'] = assessment['relevant_products']
            threat['match_type'] = assessment['match_type']
            if assessment['is_relevant']:
                hits.append({**threat, 'alert_reason': assessment['reason']})
        hits.sort(key=lambda t: (LABEL_ORDER.get(t.get('priority_label'), 9),
                                 -(t.get('priority_score') or t.get('cvss_score') or 0)))
        return hits

    # Kept for older callers
    def filter_critical_threats(self, threats):
        return self.patch_list(threats)

    def generate_alerts(self, threats):
        """Print the patch list and return it."""
        console.print(f"[cyan]📋 Organization: {self.org_profile.get('org_name', 'Unknown')}[/cyan]")
        console.print(f"[cyan]🛡️ Tech stack: {', '.join(self.tech_stack) or 'N/A'}[/cyan]\n")

        hits = self.patch_list(threats)

        table = Table(title="🩹 Your patch list (top 10)")
        table.add_column("CVE ID")
        table.add_column("Priority")
        table.add_column("Score")
        table.add_column("Affects")
        for t in hits[:10]:
            table.add_row(t['cve_id'], t.get('priority_label', '-'),
                          str(t.get('priority_score', t.get('cvss_score'))), ', '.join(t['matched_products']))
        console.print(table)

        now = sum(1 for t in hits if t.get('priority_label') == 'Patch now')
        console.print(Panel(
            f"{len(hits)} of {len(threats)} CVEs affect your stack. {now} to patch now.",
            title="🐶 Watchdog summary",
            border_style="red" if now else "green",
        ))
        return hits


if __name__ == "__main__":
    WatchdogAgent().generate_alerts([])
