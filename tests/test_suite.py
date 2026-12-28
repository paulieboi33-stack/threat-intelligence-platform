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
from api_integration import ThreatAPI  # noqa: E402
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
