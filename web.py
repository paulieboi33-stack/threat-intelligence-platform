#!/usr/bin/env python3
"""
Patch Watch web app
===================
The pages a small business uses:

    /                      your businesses
    /businesses/new        add a business and pick its software
    /b/<slug>              its patch list, most urgent first
    /b/<slug>/edit         change its software or WordPress plugins
    /b/<slug>/brief        today's brief

Business profiles are JSON files in data/profiles/. The patch list is
worked out live from the threat database, so it is current as soon as a
pipeline run finishes.
"""

import json
import re
import secrets
import sys
from datetime import date
from pathlib import Path

from flask import Blueprint, abort, redirect, render_template, request, session, url_for

import settings

sys.path.insert(0, str(settings.AGENTS_DIR))
sys.path.insert(0, str(settings.BASE_DIR))

import briefer  # noqa: E402
from llm import LLMClient  # noqa: E402
from matcher import PRODUCT_CATALOG  # noqa: E402
from watchdog import WatchdogAgent  # noqa: E402
from data.persistence import ThreatDatabase  # noqa: E402

bp = Blueprint("web", __name__, template_folder=str(settings.TEMPLATE_DIR / "web"))

# How the software picker groups the catalog
CATEGORIES = {
    "Website": ["WordPress", "Drupal", "Joomla", "Apache HTTP Server", "Nginx", "PHP", "Apache Tomcat"],
    "Computers and office": ["Microsoft Windows", "Microsoft Office", "Microsoft Exchange", "Microsoft SharePoint",
                             "Google Chrome", "Microsoft Edge", "Mozilla Firefox", "Adobe Acrobat Reader", "Java"],
    "Network and remote access": ["Fortinet FortiOS", "SonicWall", "Cisco IOS XE", "Palo Alto PAN-OS",
                                  "Ivanti Connect Secure", "Citrix NetScaler", "OpenSSH", "OpenSSL"],
    "Servers and databases": ["Linux", "MySQL", "PostgreSQL", "VMware ESXi", "Synology DSM", "Kubernetes",
                              "Node.js", "Python", "Apache Log4j"],
    "Business tools": ["Atlassian Confluence", "Jenkins", "GitLab", "MOVEit Transfer"],
}
# Anything in the catalog but not listed above still shows up
_listed = {p for group in CATEGORIES.values() for p in group}
_rest = [p for p in PRODUCT_CATALOG if p not in _listed]
if _rest:
    CATEGORIES["Other"] = _rest

LABELS = ["Patch now", "Patch this week", "Plan to patch", "Monitor"]


# ── profiles ──────────────────────────────────────────────────────────────
def profiles_dir() -> Path:
    path = settings.PROFILES_DIR
    path.mkdir(parents=True, exist_ok=True)
    return path


def list_profiles():
    out = []
    for path in sorted(profiles_dir().glob("*.json")):
        try:
            profile = json.loads(path.read_text())
        except json.JSONDecodeError:
            continue
        profile["slug"] = path.stem
        out.append(profile)
    return out


def load_profile(slug: str):
    if not re.fullmatch(r"[a-z0-9-]+", slug or ""):
        return None
    path = profiles_dir() / f"{slug}.json"
    if not path.exists():
        return None
    profile = json.loads(path.read_text())
    profile["slug"] = slug
    return profile


def save_profile(profile: dict, slug: str = None) -> str:
    slug = slug or briefer.slugify(profile["org_name"])
    base, n = slug, 2
    while slug != profile.get("slug") and (profiles_dir() / f"{slug}.json").exists():
        slug, n = f"{base}-{n}", n + 1
    data = {k: v for k, v in profile.items() if k != "slug"}
    (profiles_dir() / f"{slug}.json").write_text(json.dumps(data, indent=2))
    return slug


def profile_from_form(form) -> tuple:
    """Read and check the business form. Returns (profile, errors)."""
    errors = []
    name = form.get("org_name", "").strip()
    if not name:
        errors.append("Give the business a name.")
    stack = [p for p in form.getlist("tech_stack") if p in PRODUCT_CATALOG]
    if not stack:
        errors.append("Pick at least one piece of software.")
    plugins = [p.strip() for p in re.split(r"[,\n]", form.get("wordpress_plugins", "")) if p.strip()]
    email = form.get("email", "").strip()
    if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        errors.append("That email address doesn't look right.")
    profile = {"org_name": name[:80], "tech_stack": stack, "email": email,
               "wordpress_plugins": plugins[:50] if "WordPress" in stack else []}
    return profile, errors


# ── data ──────────────────────────────────────────────────────────────────
def patch_list_for(profile):
    threats = ThreatDatabase(settings.DB_PATH).get_all_threats()
    for t in threats:
        t["kev"] = bool(t.get("kev"))
    return WatchdogAgent(org_profile=profile).patch_list(threats), len(threats)


def latest_brief(profile):
    path = settings.OUTPUT_DIR / "briefs" / f"{profile['slug']}-latest.json"
    if path.exists():
        brief = json.loads(path.read_text())
        if brief.get("date") == date.today().isoformat():
            return brief
    plist, total = patch_list_for(profile)
    # Built on the page, so no AI call: the scheduled pipeline run writes the AI version
    return briefer.build_brief(plist, profile, total, llm=LLMClient(provider="none"))


# ── CSRF ──────────────────────────────────────────────────────────────────
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


def check_csrf():
    if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
        abort(400, "This form expired. Go back, reload the page and try again.")


def data_status():
    """What the pages say about how fresh the data is."""
    path = settings.VAR_DIR / "last_run.json"
    try:
        info = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {"mode": "none", "text": "No data yet. Run python3 main.py to load vulnerabilities."}
    when = info.get("at", "").replace("T", " ")
    if info.get("mode") == "demo":
        snap = (info.get("snapshot") or "").split(", for offline demos")[0].rstrip(".")
        return {"mode": "demo", "text": f"Demo mode. {snap or 'A saved snapshot of real CVEs'}."}
    return {"mode": "live", "text": f"Live data from NIST and CISA, last checked {when}."}


@bp.app_context_processor
def inject():
    return {"csrf_token": csrf_token, "data_status": data_status()}


# ── pages ─────────────────────────────────────────────────────────────────
@bp.route("/")
def home():
    rows = []
    for profile in list_profiles():
        plist, _ = patch_list_for(profile)
        rows.append({
            "profile": profile,
            "now": sum(1 for t in plist if t.get("priority_label") == "Patch now"),
            "week": sum(1 for t in plist if t.get("priority_label") == "Patch this week"),
            "total": len(plist),
        })
    return render_template("home.html", rows=rows)


@bp.route("/businesses/new", methods=["GET", "POST"])
def new_business():
    profile, errors = {"org_name": "", "tech_stack": [], "wordpress_plugins": [], "email": ""}, []
    if request.method == "POST":
        check_csrf()
        profile, errors = profile_from_form(request.form)
        if not errors:
            slug = save_profile(profile)
            return redirect(url_for("web.business", slug=slug))
    return render_template("edit.html", profile=profile, errors=errors, categories=CATEGORIES, is_new=True)


@bp.route("/b/<slug>")
def business(slug):
    profile = load_profile(slug) or abort(404)
    plist, total = patch_list_for(profile)
    label = request.args.get("show")
    shown = [t for t in plist if t.get("priority_label") == label] if label in LABELS else plist
    counts = {lbl: sum(1 for t in plist if t.get("priority_label") == lbl) for lbl in LABELS}
    return render_template("business.html", profile=profile, items=shown[:100], counts=counts,
                           total=total, affecting=len(plist), label=label, labels=LABELS)


@bp.route("/b/<slug>/edit", methods=["GET", "POST"])
def edit_business(slug):
    profile = load_profile(slug) or abort(404)
    errors = []
    if request.method == "POST":
        check_csrf()
        updated, errors = profile_from_form(request.form)
        if not errors:
            updated["slug"] = slug
            save_profile(updated, slug=slug)
            return redirect(url_for("web.business", slug=slug))
        profile = {**updated, "slug": slug}
    return render_template("edit.html", profile=profile, errors=errors, categories=CATEGORIES, is_new=False)


@bp.route("/how-it-works")
def how_it_works():
    return render_template("how.html", catalog_size=len(PRODUCT_CATALOG))


@bp.app_errorhandler(404)
def not_found(e):
    return render_template("message.html", title="Page not found",
                           text="That page doesn't exist. It may be a business that was removed."), 404


@bp.route("/b/<slug>/brief")
def brief(slug):
    profile = load_profile(slug) or abort(404)
    return briefer.render_html(latest_brief(profile))
