#!/usr/bin/env python3
"""
Scout Agent - Threat Feeds
==========================
Collects CVEs from the two official U.S. government sources:

- NVD CVE API 2.0 (NIST): every published CVE, with CVSS scores and the
  CPE product data the Matcher uses.
- CISA Known Exploited Vulnerabilities (KEV): CVEs attackers are using now.

Every NVD CVE that is also in KEV is marked kev=True, so the Prioritizer
can push it to the top.
"""

import time
from datetime import datetime, timedelta

import requests
from rich.console import Console
from rich.table import Table

import settings

console = Console()

NVD_PAGE_SIZE = 2000          # NVD's maximum
NVD_KEV_WINDOW_DAYS = 90      # how far back to pull newly exploited CVEs


def calculate_severity(cvss_score):
    """Map a CVSS base score to its severity band."""
    if cvss_score >= 9.0:
        return "Critical"
    if cvss_score >= 7.0:
        return "High"
    if cvss_score >= 4.0:
        return "Medium"
    return "Low"


def _cvss(metrics):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        try:
            return float(metrics[key][0]["cvssData"]["baseScore"])
        except (KeyError, IndexError, TypeError, ValueError):
            continue
    return None


def _affected_cpes(cve):
    """All CPE strings NVD marks as vulnerable, from every config node."""
    found = []

    def walk(node):
        for match in node.get("cpeMatch", []):
            if match.get("vulnerable", True) and match.get("criteria"):
                found.append(match["criteria"])
        for child in node.get("nodes", []) or node.get("children", []):
            walk(child)

    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            walk(node)
    return list(dict.fromkeys(found))


def parse_nvd_cve(cve):
    """Turn one NVD 'cve' object into our threat dict."""
    description = ""
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            description = desc.get("value", "")
            break
    if not description and cve.get("descriptions"):
        description = cve["descriptions"][0].get("value", "")

    score = _cvss(cve.get("metrics", {}))
    kev = bool(cve.get("cisaExploitAdd"))
    return {
        "source": "NVD",
        "cve_id": cve.get("id"),
        "title": cve.get("cisaVulnerabilityName") or description[:100] or cve.get("id"),
        "description": description,
        "cvss_score": score if score is not None else 0.0,
        "cvss_missing": score is None,
        "severity": calculate_severity(score or 0.0),
        "published": cve.get("published"),
        "modified": cve.get("lastModified"),
        "vuln_status": cve.get("vulnStatus"),
        "affected_cpes": _affected_cpes(cve),
        "kev": kev,
        "exploit_available": kev,
        "kev_due_date": cve.get("cisaActionDue"),
        "references": [r.get("url") for r in cve.get("references", [])[:5]],
    }


class ThreatAPI:
    """Threat intelligence API client"""

    def __init__(self):
        self.base_urls = {
            'nvd': settings.NVD_API_URL,
            'cisa_kev': settings.CISA_KEV_URL,
        }
        self.api_key = settings.NVD_API_KEY  # optional, raises NVD rate limits

    # ── NVD ───────────────────────────────────────────────────────────────
    def _nvd_get(self, params, flags=()):
        """GET from NVD. `flags` are value-less parameters such as hasKev."""
        headers = {"apiKey": self.api_key} if self.api_key else {}
        url = self.base_urls['nvd'] + ("?" + "&".join(flags) if flags else "")
        response = requests.get(url, params=params, headers=headers,
                                timeout=settings.HTTP_TIMEOUT)
        if response.status_code != 200:
            raise RuntimeError(f"NVD API error {response.status_code}: {response.text[:100]}")
        return response.json()

    def _nvd_paged(self, params, limit, flags=()):
        """Follow NVD pagination until `limit` CVEs or the end of results."""
        threats, start = [], 0
        while len(threats) < limit:
            page = dict(params, resultsPerPage=min(NVD_PAGE_SIZE, limit - len(threats)), startIndex=start)
            data = self._nvd_get(page, flags)
            vulns = data.get("vulnerabilities", [])
            threats.extend(parse_nvd_cve(v["cve"]) for v in vulns if v.get("cve", {}).get("id"))
            start += len(vulns)
            if not vulns or start >= data.get("totalResults", 0):
                break
            # NVD allows 5 requests per 30 s without a key, 50 with one
            time.sleep(0.6 if self.api_key else 6)
        return threats[:limit]

    def fetch_nvd_threats(self, days=30, limit=500):
        """CVEs published in the last `days` days."""
        console.print("[yellow]📥 Fetching from NVD CVE API...[/yellow]")
        end = datetime.utcnow()
        params = {
            'pubStartDate': (end - timedelta(days=days)).strftime('%Y-%m-%dT00:00:00.000'),
            'pubEndDate': end.strftime('%Y-%m-%dT23:59:59.999'),
        }
        try:
            threats = self._nvd_paged(params, limit)
        except Exception as e:
            console.print(f"[red]✗ Error fetching NVD data: {str(e)[:200]}[/red]")
            return []
        console.print(f"[green]✓ Retrieved {len(threats)} CVEs from NVD[/green]")
        self._display_threat_summary(threats[:3])
        return threats

    def fetch_nvd_recent_kev(self, days=NVD_KEV_WINDOW_DAYS, limit=200):
        """CVEs CISA added to KEV in the last `days` days, with NVD's full detail."""
        console.print("[yellow]📥 Fetching recently exploited CVEs from NVD...[/yellow]")
        end = datetime.utcnow()
        params = {
            'kevStartDate': (end - timedelta(days=days)).strftime('%Y-%m-%dT00:00:00.000'),
            'kevEndDate': end.strftime('%Y-%m-%dT23:59:59.999'),
        }
        try:
            threats = self._nvd_paged(params, limit, flags=("hasKev",))
        except Exception as e:
            console.print(f"[red]✗ Error fetching NVD KEV data: {str(e)[:200]}[/red]")
            return []
        for t in threats:
            t["source"] = "CISA KEV"
            t["kev"] = t["exploit_available"] = True
        console.print(f"[green]✓ Retrieved {len(threats)} recently exploited CVEs[/green]")
        return threats

    # ── CISA KEV catalog ──────────────────────────────────────────────────
    def fetch_kev_catalog(self):
        """The whole KEV catalog as {cve_id: entry}. Empty if unreachable."""
        try:
            response = requests.get(self.base_urls['cisa_kev'], timeout=settings.HTTP_TIMEOUT)
            if response.status_code != 200:
                console.print(f"[red]✗ CISA KEV error: {response.status_code}[/red]")
                return {}
            return {v["cveID"]: v for v in response.json().get("vulnerabilities", []) if v.get("cveID")}
        except Exception as e:
            console.print(f"[red]✗ Error fetching CISA KEV: {str(e)[:200]}[/red]")
            return {}

    def fetch_cisa_kev(self, limit=20, catalog=None):
        """Newest KEV entries as threats (used when NVD is unreachable)."""
        console.print("[yellow]📥 Checking CISA Known Exploited Vulnerabilities...[/yellow]")
        catalog = self.fetch_kev_catalog() if catalog is None else catalog
        newest = sorted(catalog.values(), key=lambda v: v.get('dateAdded', ''), reverse=True)[:limit]
        threats = []
        for v in newest:
            threats.append({
                'id': v.get('cveID'),
                'source': 'CISA KEV',
                'cve_id': v.get('cveID'),
                'title': v.get('vulnerabilityName', 'Unknown'),
                'description': v.get('shortDescription', ''),
                'cvss_score': 9.0,       # KEV has no CVSS; NVD detail replaces this when available
                'cvss_missing': True,
                'severity': 'Critical',
                'exploit_available': True,
                'known_exploit': True,
                'kev': True,
                'kev_date': v.get('dateAdded', ''),
                'kev_due_date': v.get('dueDate', ''),
                'vendor': v.get('vendorProject', ''),
                'product': v.get('product', ''),
            })
        if threats:
            console.print(f"[green]✓ Retrieved {len(threats)} CISA KEV threats (of {len(catalog)} in catalog)[/green]")
            self._display_threat_summary(threats[:3])
        return threats

    # ── Combined ──────────────────────────────────────────────────────────
    def combine_all_threats(self, days=30, limit=500):
        """Recent NVD CVEs plus recently exploited ones, de-duplicated, KEV-marked."""
        console.print("\n[yellow]🔗 Combining threats from all sources...[/yellow]")
        catalog = self.fetch_kev_catalog()

        by_id = {}
        for t in self.fetch_nvd_recent_kev() + self.fetch_nvd_threats(days=days, limit=limit):
            by_id.setdefault(t["cve_id"], t)

        # NVD unreachable: fall back to the KEV catalog's own entries
        if not by_id and catalog:
            for t in self.fetch_cisa_kev(catalog=catalog):
                by_id[t["cve_id"]] = t

        for cve_id, t in by_id.items():
            entry = catalog.get(cve_id)
            if entry:
                t["kev"] = t["exploit_available"] = t["known_exploit"] = True
                t["kev_due_date"] = t.get("kev_due_date") or entry.get("dueDate")
                t.setdefault("vendor", entry.get("vendorProject", ""))
                t.setdefault("product", entry.get("product", ""))

        threats = list(by_id.values())
        console.print(f"[green]✓ Total threats collected: {len(threats)} "
                      f"({sum(1 for t in threats if t.get('kev'))} actively exploited)[/green]")
        return threats

    # ── Helpers ───────────────────────────────────────────────────────────
    def _calculate_severity(self, cvss_score):
        return calculate_severity(cvss_score)

    def _display_threat_summary(self, threats):
        if not threats:
            return
        table = Table(title="📦 Sample Threats Retrieved")
        table.add_column("CVE ID", style="cyan")
        table.add_column("Severity")
        table.add_column("CVSS Score")
        table.add_column("Title (Truncated)")
        for threat in threats[:5]:
            title = threat.get('title') or 'Unknown'
            table.add_row(threat.get('cve_id', 'Unknown'), threat.get('severity', 'Unknown'),
                          str(threat.get('cvss_score', 'N/A')), title[:50] + ("..." if len(title) > 50 else ""))
        console.print(table)


if __name__ == "__main__":
    threats = ThreatAPI().combine_all_threats()
    console.print(f"Total threats from all sources: {len(threats)}")
