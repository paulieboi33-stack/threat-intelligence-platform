#!/usr/bin/env python3
"""
Patch Prioritizer
=================
Turns three public signals into one 0-100 patch priority score:

- CVSS base score (how bad it is if exploited)        up to 45 points
- CISA KEV listing (attackers are using it right now) 30 points
- EPSS probability (chance of exploitation in the
  next 30 days, from FIRST.org)                       up to 25 points

When EPSS has no score yet (brand-new CVEs, or offline demo runs), CVSS
fills its share (up to 70 points), so an unknown is treated with caution
rather than as "unlikely".

The score maps to a plain label a small business can act on.
"""

import requests

import settings

EPSS_URL = "https://api.first.org/data/v1/epss"

LABELS = [
    (65, "Patch now"),
    (45, "Patch this week"),
    (25, "Plan to patch"),
    (0, "Monitor"),
]


def priority_score(cvss, kev=False, epss=None) -> float:
    cvss = float(cvss or 0)
    kev_points = 30 if kev else 0
    if epss is None:
        score = cvss * 7 + kev_points
    else:
        score = cvss * 4.5 + kev_points + float(epss) * 25
    return round(min(score, 100.0), 1)


def priority_label(score: float, kev: bool = False) -> str:
    if kev:
        return "Patch now"   # actively exploited always goes to the top
    for floor, label in LABELS:
        if score >= floor:
            return label
    return "Monitor"


def fetch_epss(cve_ids, chunk_size=100) -> dict:
    """Return {cve_id: (epss, percentile)} for the CVEs FIRST.org knows."""
    results = {}
    ids = [c for c in dict.fromkeys(cve_ids) if c and c.startswith("CVE-")]
    for i in range(0, len(ids), chunk_size):
        chunk = ids[i:i + chunk_size]
        try:
            r = requests.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=settings.HTTP_TIMEOUT)
            if r.status_code != 200:
                continue
            for row in r.json().get("data", []):
                results[row["cve"]] = (float(row.get("epss", 0)), float(row.get("percentile", 0)))
        except Exception:
            continue
    return results


def prioritize(threats, epss_lookup=None):
    """Add epss, priority_score and priority_label to each threat (in place)."""
    if epss_lookup is None:
        epss_lookup = fetch_epss([t.get("cve_id") for t in threats])
    for t in threats:
        if t.get("cve_id") in epss_lookup:
            t["epss"], t["epss_percentile"] = epss_lookup[t["cve_id"]]
        kev = bool(t.get("kev") or t.get("known_exploit"))
        t["kev"] = kev
        t["priority_score"] = priority_score(t.get("cvss_score"), kev, t.get("epss"))
        t["priority_label"] = priority_label(t["priority_score"], kev)
    return threats
