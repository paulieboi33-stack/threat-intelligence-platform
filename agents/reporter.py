#!/usr/bin/env python3
"""
Reporter Agent - Patch Reports
==============================
Writes the patch list as an HTML page and a Markdown file, and prints a
short summary to the console.
"""

from datetime import datetime
from pathlib import Path

import jinja2
from rich.console import Console
from rich.panel import Panel

import settings

console = Console()


def _counts(threats):
    return {sev: sum(1 for t in threats if t.get('severity') == sev)
            for sev in ('Critical', 'High', 'Medium', 'Low')}


class ReporterAgent:
    """Threat intelligence reporting agent"""

    def __init__(self, template_path=None):
        self.template = Path(template_path or (settings.TEMPLATE_DIR / 'report.html'))

    def _context(self, threats, patch_list, org_profile):
        patch_list = patch_list if patch_list is not None else []
        org_profile = org_profile or {}
        return {
            'org_name': org_profile.get('org_name', 'Your business'),
            'tech_stack': org_profile.get('tech_stack', []),
            'total_threats': len(threats),
            'counts': _counts(threats),
            'kev_count': sum(1 for t in threats if t.get('kev') or t.get('exploit_available')),
            'patch_list': patch_list,
            'patch_now': [t for t in patch_list if t.get('priority_label') == 'Patch now'],
            'now': datetime.now().strftime('%Y-%m-%d %H:%M'),
        }

    def generate_console_report(self, threats, patch_list=None):
        c = _counts(threats)
        lines = [f"CVEs reviewed: {len(threats)}",
                 f"Critical: {c['Critical']} | High: {c['High']} | Medium: {c['Medium']} | Low: {c['Low']}"]
        if patch_list is not None:
            now = sum(1 for t in patch_list if t.get('priority_label') == 'Patch now')
            lines.append(f"Affect your stack: {len(patch_list)} ({now} to patch now)")
        console.print(Panel("\n".join(lines), title="📊 Summary", border_style="blue"))

    def generate_html_report(self, threats, patch_list=None, org_profile=None):
        try:
            env = jinja2.Environment(
                loader=jinja2.FileSystemLoader(str(self.template.parent)),
                autoescape=jinja2.select_autoescape(['html']),
            )
            html = env.get_template(self.template.name).render(**self._context(threats, patch_list, org_profile))
        except Exception as e:
            console.print(f"[red]✗ Error generating HTML report: {str(e)}[/red]")
            return ""
        settings.ensure_dirs()
        output_path = settings.OUTPUT_DIR / 'report.html'
        output_path.write_text(html)
        console.print(f"[green]✓ HTML report generated: {output_path}[/green]")
        return str(output_path)

    def generate_markdown_report(self, threats, patch_list=None, org_profile=None):
        ctx = self._context(threats, patch_list, org_profile)
        lines = [
            f"# Patch report for {ctx['org_name']}",
            f"Generated {ctx['now']}",
            "",
            f"- CVEs reviewed: {ctx['total_threats']} ({ctx['kev_count']} actively exploited)",
            f"- Affect your stack: {len(ctx['patch_list'])}",
            f"- Patch now: {len(ctx['patch_now'])}",
            "",
            "## Your patch list",
            "",
        ]
        if not ctx['patch_list']:
            lines.append("Nothing in this run affects your tech stack.")
        for t in ctx['patch_list'][:25]:
            lines += [
                f"### {t['cve_id']}: {t.get('priority_label', 'Unrated')} (score {t.get('priority_score', '-')})",
                f"- Affects: {', '.join(t.get('matched_products') or [])}",
                ("- No CVSS score yet" if t.get('cvss_missing') else f"- CVSS {t.get('cvss_score')} {t.get('severity')}")
                + (" · actively exploited (CISA KEV)" if t.get('kev') else "")
                + (f" · EPSS {t['epss']:.1%}" if t.get('epss') is not None else ""),
            ]
            if t.get('kev_due_date'):
                lines.append(f"- CISA fix-by date: {t['kev_due_date']}")
            summary = t.get('ai_summary') or t.get('description') or ''
            lines += ["", summary, ""]
        settings.ensure_dirs()
        output_path = settings.OUTPUT_DIR / 'report.md'
        output_path.write_text("\n".join(lines))
        console.print(f"[green]✓ Markdown report generated: {output_path}[/green]")
        return str(output_path)
