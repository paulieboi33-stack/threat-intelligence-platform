#!/usr/bin/env python3
"""
Briefer Agent - Daily Patch Brief
=================================
Turns one business's patch list into a short brief its owner can read in a
minute: what to update today, what can wait until later this week, and why.

Every fact in the brief comes from the data (NVD, CISA KEV, EPSS). The AI
model, when available, only writes the short opening paragraph from those
facts; without a model the brief is still complete. That paragraph is then
checked against the facts with the golden set in brief_check.py, and if any
rule fails the plain template is used instead.
"""

import json
import re
from datetime import date as date_cls
from pathlib import Path

import jinja2

import settings
import brief_check
import runlog
from api_integration import calculate_severity
from llm import LLMClient

MAX_ITEMS = 10
WHEN = {"Patch now": "today", "Patch this week": "within 7 days",
        "Plan to patch": "within 30 days", "Monitor": "no action yet"}

INTRO_SYSTEM = (
    "You write the opening of a daily security brief for a small business owner who is not technical. "
    "Write 2 or 3 short sentences in plain English. Use only the facts provided. Do not add numbers, "
    "product names, dates or advice that are not in the facts. No greeting, no sign-off, no markdown."
)


def slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (name or "business").lower()).strip("-") or "business"


def _why(t: dict) -> str:
    parts = []
    if t.get("kev"):
        parts.append("Attackers are already using this flaw (CISA lists it as actively exploited).")
    if t.get("epss") is not None:
        parts.append(f"FIRST.org estimates a {t['epss']:.0%} chance it is exploited in the next 30 days.")
    if t.get("cvss_score") and not t.get("cvss_missing"):
        severity = (t.get("severity") or calculate_severity(float(t["cvss_score"]))).lower()
        parts.append(f"Rated {severity} ({t['cvss_score']}/10).")
    return " ".join(parts)


def _action(t: dict) -> str:
    if t.get("remediation"):
        return t["remediation"]
    products = t.get("matched_products") or []
    if products == ["WordPress"] and "plugin" in (t.get("description") or "").lower():
        return "Update the affected WordPress plugin, or turn it off until an update is available."
    target = " and ".join(products) or "the affected software"
    return f"Install the latest security update for {target}."


def build_brief(patch_list, profile, total_reviewed, llm=None, today=None):
    """Return the brief as a dict. `patch_list` is the Watchdog's ranked list."""
    today = today or date_cls.today()
    counts = {label: sum(1 for t in patch_list if t.get("priority_label") == label) for label in WHEN}
    urgent = [t for t in patch_list if t.get("priority_label") in ("Patch now", "Patch this week")]

    items = []
    for t in urgent[:MAX_ITEMS]:
        items.append({
            "cve_id": t["cve_id"],
            "products": t.get("matched_products") or [],
            "label": t.get("priority_label"),
            "when": WHEN.get(t.get("priority_label"), ""),
            "score": t.get("priority_score"),
            "summary": t.get("ai_summary") or (t.get("description") or "")[:280],
            "why": _why(t),
            "action": _action(t),
            "kev_due_date": t.get("kev_due_date"),
            "link": f"https://nvd.nist.gov/vuln/detail/{t['cve_id']}",
        })

    now_n, week_n = counts["Patch now"], counts["Patch this week"]
    if now_n:
        headline = f"{now_n} update{'s' if now_n != 1 else ''} to install today"
    elif week_n:
        headline = f"Nothing urgent today. {week_n} update{'s' if week_n != 1 else ''} to plan this week"
    else:
        headline = "Nothing in your stack needs patching right now"

    fallback_intro = (
        f"I checked {total_reviewed} new vulnerabilities against your software. "
        f"{len(patch_list)} affect something you run: {now_n} to patch today, {week_n} this week, "
        f"and {counts['Plan to patch'] + counts['Monitor']} that can wait."
    )
    intro, written_by = fallback_intro, "template"
    intro_check = []
    llm = llm or LLMClient()
    if llm.available and patch_list:
        facts = {
            "business": profile.get("org_name"),
            "software_they_run": profile.get("tech_stack", []),
            "new_vulnerabilities_checked": total_reviewed,
            "affect_their_software": len(patch_list),
            "patch_today": now_n, "patch_this_week": week_n,
            "can_wait": counts["Plan to patch"] + counts["Monitor"],
            "top_items": [{"cve": i["cve_id"], "affects": i["products"], "when": i["when"],
                           "actively_exploited": "CISA" in i["why"]} for i in items[:3]],
        }
        text = llm.generate("Facts:\n" + json.dumps(facts, indent=1), system=INTRO_SYSTEM, max_tokens=1500)
        if text:
            intro_check = brief_check.check_intro(text, facts)
            if brief_check.passed(intro_check):
                intro, written_by = text, f"{llm.provider}:{llm.model_name}"
            else:
                written_by = "template (AI intro failed the fact check)"
                runlog.log_step("briefer", "ai_intro_rejected", business=profile.get("org_name"),
                                rules=[r["rule"] for r in brief_check.failures(intro_check)])

    brief = {
        "org_name": profile.get("org_name", "Your business"),
        "slug": slugify(profile.get("org_name")),
        "date": today.isoformat(),
        "tech_stack": profile.get("tech_stack", []),
        "headline": headline,
        "intro": intro,
        "intro_written_by": written_by,
        "counts": counts,
        "total_reviewed": total_reviewed,
        "affecting": len(patch_list),
        "items": items,
        "later_count": max(len(patch_list) - len(items), 0),
        "intro_check": intro_check,
    }
    brief["brief_check"] = brief_check.check_brief(brief)
    runlog.log_step("briefer", "brief_built", business=brief["org_name"], headline=headline,
                    intro_written_by=written_by, items=len(items),
                    failed_rules=[r["rule"] for r in brief_check.failures(brief["brief_check"])])
    return brief


def render_markdown(brief: dict) -> str:
    lines = [f"# {brief['headline']}", f"{brief['org_name']} · {brief['date']}", "", brief["intro"], ""]
    for i, item in enumerate(brief["items"], 1):
        lines += [
            f"## {i}. {', '.join(item['products'])}: {item['label']} ({item['when']})",
            f"{item['cve_id']} · {item['link']}",
            "",
            item["summary"],
            "",
            f"Why: {item['why']}",
            f"What to do: {item['action']}",
        ]
        if item.get("kev_due_date"):
            lines.append(f"CISA's fix-by date for federal agencies: {item['kev_due_date']}")
        lines.append("")
    if brief["later_count"]:
        lines.append(f"{brief['later_count']} lower-priority items can wait. They're in your full patch report.")
    return "\n".join(lines).strip() + "\n"


def render_html(brief: dict) -> str:
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(settings.TEMPLATE_DIR)),
                             autoescape=jinja2.select_autoescape(["html"]))
    return env.get_template("brief.html").render(b=brief)


def save_brief(brief: dict, out_dir=None) -> dict:
    """Write the brief as JSON, Markdown and HTML. Returns the paths."""
    out = Path(out_dir or settings.OUTPUT_DIR / "briefs")
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{brief['slug']}-{brief['date']}"
    paths = {"json": out / f"{stem}.json", "md": out / f"{stem}.md", "html": out / f"{stem}.html"}
    paths["json"].write_text(json.dumps(brief, indent=2))
    paths["md"].write_text(render_markdown(brief))
    paths["html"].write_text(render_html(brief))
    (out / f"{brief['slug']}-latest.json").write_text(json.dumps(brief, indent=2))
    return {k: str(v) for k, v in paths.items()}


def load_profiles():
    """Every business profile: data/profiles/*.json, or the single org_profile.json."""
    profiles = []
    if settings.PROFILES_DIR.is_dir():
        for path in sorted(settings.PROFILES_DIR.glob("*.json")):
            try:
                profiles.append(json.loads(path.read_text()))
            except json.JSONDecodeError:
                continue
    if not profiles and Path(settings.ORG_PROFILE_PATH).exists():
        profiles.append(json.loads(Path(settings.ORG_PROFILE_PATH).read_text()))
    return profiles
