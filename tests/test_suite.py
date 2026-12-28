#!/usr/bin/env python3
"""
Patch Watch test suite
======================
Runs offline: every HTTP call is mocked, and each test uses a temporary
database and output folder, so the repo's own data is never touched.

Run:  python3 -m unittest discover -s tests -v
  or: python3 tests/test_suite.py
"""

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "agents"))

import settings  # noqa: E402
import analyst  # noqa: E402
import alerter  # noqa: E402
import mitre_mapper  # noqa: E402
from api_integration import ThreatAPI, parse_nvd_cve  # noqa: E402
from matcher import match_threat  # noqa: E402
from prioritizer import fetch_epss, prioritize, priority_label, priority_score  # noqa: E402
from mitre_mapper import MitreMapper  # noqa: E402
from reporter import ReporterAgent  # noqa: E402
from scout import ScoutAgent  # noqa: E402
from watchdog import WatchdogAgent  # noqa: E402
from data.persistence import ThreatDatabase  # noqa: E402


def fake_response(status=200, payload=None):
    resp = mock.Mock()
    resp.status_code = status
    resp.json.return_value = payload or {}
    resp.text = json.dumps(payload or {})
    return resp


NVD_PAYLOAD = {
    "vulnerabilities": [
        {"cve": {
            "id": "CVE-2026-0001",
            "published": "2026-05-01T00:00:00",
            "lastModified": "2026-05-02T00:00:00",
            "descriptions": [{"lang": "en", "value": "SQL injection in the WordPress plugin login form."}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
        }},
        {"cve": {
            "id": "CVE-2026-0002",
            "descriptions": [{"lang": "en", "value": "Minor information leak."}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 3.1}}]},
        }},
    ]
}

KEV_PAYLOAD = {
    "vulnerabilities": [
        {"cveID": "CVE-2020-1111", "vulnerabilityName": "Old one", "dateAdded": "2021-01-01"},
        {"cveID": "CVE-2026-2222", "vulnerabilityName": "New one", "dateAdded": "2026-05-10"},
    ]
}


class TempDirTestCase(unittest.TestCase):
    """Points every path in settings at a throwaway folder."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        tmp = Path(self.tmp.name)
        self.db_path = tmp / "threats.db"
        patches = [
            mock.patch.object(settings, "DB_PATH", self.db_path),
            mock.patch.object(settings, "OUTPUT_DIR", tmp / "outputs"),
            mock.patch.object(settings, "DATA_DIR", tmp),
            mock.patch.object(settings, "ALERT_STATE_PATH", tmp / "alert_state.json"),
            mock.patch.object(analyst, "DB_PATH", str(self.db_path)),
            mock.patch.object(mitre_mapper, "DB_PATH", str(self.db_path)),
            mock.patch.object(alerter, "DB_PATH", str(self.db_path)),
            mock.patch.object(alerter, "ALERT_STATE_PATH", str(tmp / "alert_state.json")),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.tmp.cleanup)


class TestSettings(unittest.TestCase):
    def test_default_paths_live_inside_the_repo(self):
        self.assertEqual(settings.BASE_DIR, REPO)
        self.assertEqual(settings.TEMPLATE_DIR, REPO / "templates")

    def test_no_machine_specific_paths_left_in_code(self):
        offenders = []
        marker = "/" + "Users" + "/"
        for path in REPO.rglob("*.py"):
            if marker in path.read_text(errors="ignore"):
                offenders.append(str(path.relative_to(REPO)))
        self.assertEqual(offenders, [])

    def test_demo_snapshot_has_only_real_cve_ids(self):
        data = json.loads(settings.DEMO_SNAPSHOT_PATH.read_text())
        self.assertGreater(len(data["threats"]), 500)
        for t in data["threats"]:
            self.assertRegex(t["cve_id"], r"^CVE-\d{4}-\d{4,}$")


class TestThreatAPI(unittest.TestCase):
    def test_nvd_parsing(self):
        with mock.patch("api_integration.requests.get", return_value=fake_response(200, NVD_PAYLOAD)):
            threats = ThreatAPI().fetch_nvd_threats(limit=10)
        self.assertEqual([t["cve_id"] for t in threats], ["CVE-2026-0001", "CVE-2026-0002"])
        self.assertEqual(threats[0]["severity"], "Critical")
        self.assertEqual(threats[0]["source"], "NVD")
        self.assertEqual(threats[1]["severity"], "Low")

    def test_nvd_failure_returns_empty_list(self):
        with mock.patch("api_integration.requests.get", side_effect=ConnectionError("offline")):
            self.assertEqual(ThreatAPI().fetch_nvd_threats(), [])

    def test_nvd_http_error_returns_empty_list(self):
        with mock.patch("api_integration.requests.get", return_value=fake_response(503)):
            self.assertEqual(ThreatAPI().fetch_nvd_threats(), [])

    def test_kev_newest_first_and_marked_exploited(self):
        with mock.patch("api_integration.requests.get", return_value=fake_response(200, KEV_PAYLOAD)):
            threats = ThreatAPI().fetch_cisa_kev(limit=1)
        self.assertEqual(len(threats), 1)
        self.assertEqual(threats[0]["cve_id"], "CVE-2026-2222")
        self.assertTrue(threats[0]["exploit_available"])
        self.assertEqual(threats[0]["source"], "CISA KEV")

    def test_severity_bands(self):
        api = ThreatAPI()
        self.assertEqual(api._calculate_severity(9.0), "Critical")
        self.assertEqual(api._calculate_severity(7.0), "High")
        self.assertEqual(api._calculate_severity(4.0), "Medium")
        self.assertEqual(api._calculate_severity(3.9), "Low")
        self.assertEqual(ScoutAgent()._calculate_severity(9.5), "Critical")


class TestDatabase(TempDirTestCase):
    def test_fresh_database_has_enrichment_columns(self):
        ThreatDatabase(self.db_path)
        cols = {r[1] for r in sqlite3.connect(self.db_path).execute("PRAGMA table_info(threats)")}
        for col in ("priority", "ai_full_analysis", "mitre_techniques"):
            self.assertIn(col, cols)

    def test_resaving_a_cve_keeps_its_enrichment(self):
        db = ThreatDatabase(self.db_path)
        db.save_threat({"cve_id": "CVE-2026-0001", "title": "t", "severity": "High",
                        "cvss_score": 8.0, "ai_summary": "Real summary"})
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE threats SET mitre_techniques = 'T1190' WHERE cve_id = 'CVE-2026-0001'")
        conn.commit()

        # A later collection run sees the same CVE again, without a summary
        db.save_threat({"cve_id": "CVE-2026-0001", "title": "t2", "severity": "Critical", "cvss_score": 9.1})
        row = conn.execute("SELECT title, ai_summary, mitre_techniques, cvss_score FROM threats").fetchone()
        self.assertEqual(row, ("t2", "Real summary", "T1190", 9.1))

    def test_old_database_gets_missing_columns(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE threats (id INTEGER PRIMARY KEY, source TEXT NOT NULL, "
                     "cve_id TEXT UNIQUE NOT NULL, title TEXT, description TEXT, cvss_score REAL, "
                     "severity TEXT, exploit_available INTEGER, published_date TEXT, modified_date TEXT, "
                     "ai_summary TEXT, tactic TEXT, collected_at TEXT, processed INTEGER)")
        conn.commit()
        ThreatDatabase(self.db_path)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(threats)")}
        self.assertIn("priority", cols)


class TestAnalyst(TempDirTestCase):
    def test_saves_priority_on_a_fresh_database(self):
        ThreatDatabase(self.db_path).save_threat({"cve_id": "CVE-2026-0001", "title": "t"})
        with mock.patch("analyst.requests.get", side_effect=ConnectionError):
            agent = analyst.AnalystAgent()
        self.assertFalse(agent.available)
        agent.save_analysis_to_db([{
            "cve_id": "CVE-2026-0001", "ai_summary": "s", "priority": "Patch Immediately",
            "threat_actor_interest": "High", "ai_analysis": {"plain_english": "s"},
        }])
        row = sqlite3.connect(self.db_path).execute("SELECT priority FROM threats").fetchone()
        self.assertEqual(row[0], "Patch Immediately")


class TestMitreMapper(unittest.TestCase):
    def test_sql_injection_maps_to_exploit_public_facing_app(self):
        threat = {"cve_id": "CVE-2026-0001", "title": "SQL injection",
                  "description": "SQL injection in a web application login form"}
        ids = [m["technique_id"] for m in MitreMapper().map_threat(threat)]
        self.assertIn("T1190", ids)


class TestWatchdog(unittest.TestCase):
    def test_missing_profile_falls_back_to_demo(self):
        dog = WatchdogAgent(org_profile_path="/nonexistent/profile.json")
        self.assertEqual(dog.org_profile["org_name"], "DemoCorp")

    def test_matches_tech_stack(self):
        dog = WatchdogAgent(org_profile_path="/nonexistent/profile.json")
        hit = dog.assess_threat_relevance({"title": "WordPress plugin flaw", "description": ""})
        miss = dog.assess_threat_relevance({"title": "Cisco router flaw", "description": "IOS XE"})
        self.assertTrue(hit["is_relevant"])
        self.assertIn("WordPress", hit["relevant_products"])
        self.assertFalse(miss["is_relevant"])


class TestReporter(TempDirTestCase):
    def test_reports_written_to_output_dir(self):
        threats = [{"cve_id": "CVE-2026-0001", "title": "t", "description": "d",
                    "severity": "Critical", "cvss_score": 9.8, "exploit_available": True}]
        rep = ReporterAgent()
        html = rep.generate_html_report(threats)
        md = rep.generate_markdown_report(threats)
        self.assertTrue(Path(html).is_file())
        self.assertTrue(Path(md).is_file())
        self.assertTrue(html.startswith(str(settings.OUTPUT_DIR)))


class TestAlerter(TempDirTestCase):
    def test_email_off_without_smtp_settings(self):
        with mock.patch.object(settings, "SMTP_HOST", ""), mock.patch("alerter.smtplib.SMTP") as smtp:
            sent = alerter.send_alert_email([{"cve_id": "CVE-2026-0001", "cvss_score": 9.8, "title": "t"}])
        self.assertFalse(sent)
        smtp.assert_not_called()


class TestNvdParsing(unittest.TestCase):
    CVE = {
        "id": "CVE-2026-1000",
        "descriptions": [{"lang": "en", "value": "x" * 500}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.8}}]},
        "cisaExploitAdd": "2026-05-01",
        "cisaActionDue": "2026-05-22",
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
        ]}]}],
    }

    def test_keeps_full_description_cpes_and_kev(self):
        t = parse_nvd_cve(self.CVE)
        self.assertEqual(len(t["description"]), 500)
        self.assertEqual(t["affected_cpes"], ["cpe:2.3:a:wordpress:wordpress:*:*:*:*:*:*:*:*"])
        self.assertTrue(t["kev"])
        self.assertEqual(t["kev_due_date"], "2026-05-22")
        self.assertEqual(t["severity"], "High")

    def test_missing_cvss_is_flagged(self):
        t = parse_nvd_cve({"id": "CVE-2026-1001", "descriptions": []})
        self.assertTrue(t["cvss_missing"])
        self.assertEqual(t["cvss_score"], 0.0)

    def test_combine_marks_kev_from_catalog(self):
        catalog = {"vulnerabilities": [{"cveID": "CVE-2026-0002", "dueDate": "2026-06-01",
                                        "vendorProject": "Acme", "product": "Widget"}]}

        def fake_get(url, **kwargs):
            if "known_exploited" in url:
                return fake_response(200, catalog)
            if "hasKev" in url:
                return fake_response(200, {"vulnerabilities": [], "totalResults": 0})
            return fake_response(200, NVD_PAYLOAD)

        with mock.patch("api_integration.requests.get", side_effect=fake_get):
            threats = {t["cve_id"]: t for t in ThreatAPI().combine_all_threats()}
        self.assertTrue(threats["CVE-2026-0002"]["kev"])
        self.assertEqual(threats["CVE-2026-0002"]["kev_due_date"], "2026-06-01")
        self.assertFalse(threats["CVE-2026-0001"]["kev"])


class TestMatcher(unittest.TestCase):
    def cpe(self, vendor, product, target_sw="*"):
        return f"cpe:2.3:a:{vendor}:{product}:1.0:*:*:*:*:{target_sw}:*:*"

    def test_exact_cpe_match(self):
        r = match_threat({"affected_cpes": [self.cpe("oracle", "mysql")]}, ["MySQL"])
        self.assertEqual((r.matched, r.match_type), (["MySQL"], "exact"))

    def test_prefix_pattern_matches_windows_versions(self):
        r = match_threat({"affected_cpes": [self.cpe("microsoft", "windows_server_2022")]}, ["Windows"])
        self.assertEqual(r.matched, ["Microsoft Windows"])

    def test_wordpress_plugin_matches_by_target_platform(self):
        r = match_threat({"affected_cpes": [self.cpe("elementor", "website_builder", "wordpress")]}, ["WordPress"])
        self.assertEqual(r.match_type, "exact")

    def test_cpe_data_blocks_keyword_false_positives(self):
        # NVD says this is a Cisco product; a passing mention of Python must not match
        threat = {"affected_cpes": [self.cpe("cisco", "ios_xe")], "description": "uses a Python script"}
        self.assertFalse(match_threat(threat, ["Python"]).is_match)

    def test_apache_means_http_server_not_every_apache_project(self):
        threat = {"affected_cpes": [self.cpe("apache", "airflow")]}
        self.assertFalse(match_threat(threat, ["Apache"]).is_match)

    def test_kev_vendor_product_match(self):
        r = match_threat({"vendor": "Microsoft", "product": "Windows"}, ["Microsoft Windows"])
        self.assertEqual(r.match_type, "kev")

    def test_keyword_fallback_needs_whole_word(self):
        self.assertTrue(match_threat({"description": "A flaw in WordPress core"}, ["WordPress"]).is_match)
        self.assertFalse(match_threat({"description": "phpmyadmin issue"}, ["PHP"]).is_match)


class TestPrioritizer(unittest.TestCase):
    def test_score_formula(self):
        self.assertEqual(priority_score(10, kev=True, epss=1.0), 100.0)
        self.assertEqual(priority_score(8.0), 56.0)          # no EPSS: CVSS fills its share
        self.assertEqual(priority_score(8.0, epss=0.5), 48.5)

    def test_labels(self):
        self.assertEqual(priority_label(20, kev=True), "Patch now")
        self.assertEqual(priority_label(70), "Patch now")
        self.assertEqual(priority_label(50), "Patch this week")
        self.assertEqual(priority_label(30), "Plan to patch")
        self.assertEqual(priority_label(10), "Monitor")

    def test_epss_fetch_and_prioritize(self):
        payload = {"data": [{"cve": "CVE-2026-0001", "epss": "0.9", "percentile": "0.99"}]}
        with mock.patch("prioritizer.requests.get", return_value=fake_response(200, payload)):
            lookup = fetch_epss(["CVE-2026-0001", "CVE-2026-0002"])
        self.assertEqual(lookup, {"CVE-2026-0001": (0.9, 0.99)})
        threats = prioritize([{"cve_id": "CVE-2026-0001", "cvss_score": 9.8},
                              {"cve_id": "CVE-2026-0002", "cvss_score": 5.0}], lookup)
        self.assertEqual(threats[0]["priority_score"], 66.6)   # 9.8*4.5 + 0.9*25
        self.assertEqual(threats[0]["priority_label"], "Patch now")
        self.assertEqual(threats[1]["priority_label"], "Plan to patch")  # 5.0*7 = 35, no EPSS

    def test_epss_failure_returns_empty(self):
        with mock.patch("prioritizer.requests.get", side_effect=ConnectionError):
            self.assertEqual(fetch_epss(["CVE-2026-0001"]), {})


class TestPatchList(TempDirTestCase):
    def test_patch_list_sorted_and_alert_only_matches(self):
        dog = WatchdogAgent(org_profile={"org_name": "Test", "tech_stack": ["WordPress", "MySQL"]})
        threats = prioritize([
            {"cve_id": "CVE-2026-0001", "cvss_score": 6.0, "description": "WordPress core bug"},
            {"cve_id": "CVE-2026-0002", "cvss_score": 7.0, "kev": True, "vendor": "Oracle", "product": "MySQL Server"},
            {"cve_id": "CVE-2026-0003", "cvss_score": 10.0, "kev": True, "vendor": "Cisco", "product": "IOS XE"},
        ], {})
        hits = dog.patch_list(threats)
        self.assertEqual([t["cve_id"] for t in hits], ["CVE-2026-0002", "CVE-2026-0001"])

        db = ThreatDatabase(self.db_path)
        db.save_threat_batch(threats, source="test")
        for t in threats:
            db.update_fields(t["cve_id"], {"matched_products": t["matched_products"], "match_type": t["match_type"]})
        alerts = alerter.get_new_critical_threats({"alerted_cves": []})
        self.assertEqual([a["cve_id"] for a in alerts], ["CVE-2026-0002"])

    def test_html_report_renders_patch_list(self):
        threats = prioritize([{"cve_id": "CVE-2026-0001", "cvss_score": 9.8, "severity": "Critical",
                               "kev": True, "description": "WordPress core bug"}], {})
        hits = WatchdogAgent(org_profile={"tech_stack": ["WordPress"]}).patch_list(threats)
        path = ReporterAgent().generate_html_report(threats, hits, {"org_name": "Test Co"})
        html = Path(path).read_text()
        self.assertIn("CVE-2026-0001", html)
        self.assertIn("Patch now", html)
        self.assertNotIn("{{", html)


class TestPipelineDemo(TempDirTestCase):
    def test_demo_run_end_to_end_offline(self):
        import main
        with mock.patch("api_integration.requests.get", side_effect=AssertionError("no network in demo")):
            pipeline = main.ThreatIntelPipeline(use_ai=False, db_path=self.db_path)
            threats = pipeline.run_pipeline(demo=True)
        conn = sqlite3.connect(self.db_path)
        total = conn.execute("SELECT COUNT(*) FROM threats").fetchone()[0]
        mapped = conn.execute("SELECT COUNT(*) FROM threats WHERE mitre_techniques NOT IN ('', '[]')").fetchone()[0]
        self.assertEqual(total, len(threats))
        self.assertGreater(mapped, 0)
        self.assertTrue((settings.OUTPUT_DIR / "report.html").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
