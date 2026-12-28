# Patch Watch

[![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Data](https://img.shields.io/badge/Live%20Data-NVD%20%2B%20CISA%20KEV-orange?style=flat-square)](https://nvd.nist.gov)

**Patch Watch tells a small business which new vulnerabilities affect the software it actually runs, and what to patch first.**

A team of AI agents pulls new CVEs from the National Vulnerability Database and CISA's Known Exploited Vulnerabilities catalog, matches them to the exact products you run, ranks them by how urgently they need patching, explains each one in plain English with a local LLM, maps it to MITRE ATT&CK, and emails you when something in your stack needs patching now.

> Status: in active development. Built by Paul Naeger, AI & Machine Learning AAS program, Lone Star College. It grew out of my multi-agent threat intelligence class project (see `docs/`).

---

## The agents

| Agent | File | What it does |
|-------|------|--------------|
| Scout | `agents/api_integration.py` | Pulls the last 30 days of CVEs from NVD (API 2.0) with their CPE product data, plus everything CISA added to KEV in the last 90 days |
| Prioritizer | `agents/prioritizer.py` | Scores each CVE 0 to 100 from CVSS, CISA KEV and FIRST.org EPSS, and labels it Patch now, Patch this week, Plan to patch or Monitor |
| Matcher | `agents/matcher.py` | Matches CVEs to 38 common business products by NVD's CPE data, then CISA KEV names, then keywords only as a last resort |
| Analyst | `agents/analyst.py` | Writes a plain-English summary, attack scenario, fix and priority for each CVE with a local LLM (Ollama) |
| MITRE Mapper | `agents/mitre_mapper.py` | Maps each CVE to ATT&CK tactics and techniques |
| Watchdog | `agents/watchdog.py` | Builds your patch list: the CVEs that affect your tech stack (`data/org_profile.json`), most urgent first |
| Reporter | `agents/reporter.py` | Writes the patch list as HTML and Markdown to `outputs/` |
| Alerter | `agents/alerter.py` | Emails new "Patch now" CVEs in your stack over SMTP |

`main.py` runs them in order and keeps everything in a SQLite database (`data/threats.db`).

---

## Quick start

```bash
git clone https://github.com/paulieboi33-stack/threat-intelligence-platform.git
cd threat-intelligence-platform
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # optional: NVD key, Ollama, SMTP

python3 main.py --demo      # offline run from the bundled snapshot of real CVEs
python3 main.py             # live run against NVD and CISA KEV
python3 -m streamlit run scripts/app.py   # dashboard at http://localhost:8501
python3 api.py                            # REST API at http://localhost:5001 (try /api/patch-list)
```

The AI step uses [Ollama](https://ollama.com) if it is running (`ollama pull llama3.1:8b`). Without it, the pipeline still runs and skips the summaries. Use `--no-ai` to skip it on purpose.

### Docker

```bash
docker compose up dashboard api           # dashboard on :8501, API on :5001
docker compose run --rm pipeline          # one live collection run
```

### Schedule it

```cron
0 */6 * * * cd /path/to/threat-intelligence-platform && .venv/bin/python main.py >> logs/pipeline.log 2>&1
```

---

## How the priority score works

| Signal | Points |
|--------|--------|
| CVSS base score (how bad it is) | up to 45 |
| Listed in CISA KEV (attackers are using it now) | 30 |
| EPSS (chance of exploitation in the next 30 days) | up to 25 |

When a CVE has no EPSS score yet, CVSS counts for up to 70 instead, so an unknown is treated with caution. Anything in CISA KEV is always "Patch now". The labels are: 65+ Patch now, 45+ Patch this week, 25+ Plan to patch, below that Monitor.

---

## Configuration

Everything is set in `.env` (see `.env.example`) and read by `settings.py`. No paths are tied to one machine.

Your tech stack lives in `data/org_profile.json`:

```json
{
  "org_name": "DemoCorp",
  "tech_stack": ["Apache", "Linux", "WordPress", "MySQL", "Python"],
  "industry": "small_business",
  "alert_threshold": 7.5
}
```

---

## Tests

```bash
python3 -m unittest discover -s tests -v
```

34 tests, all offline: the feeds are mocked and each test uses a temporary database. They cover feed parsing (CPEs, KEV marks, failures), product matching and its false-positive guards, the priority score and EPSS, database upserts and schema upgrades, AI result storage, ATT&CK mapping, the patch list, reports, alerts, and a full demo run of the pipeline.

---

## Demo data

`data/demo/threats_snapshot.json` holds 593 real CVEs collected from NVD and CISA KEV between April 17 and May 17, 2026, with 540 local-LLM summaries. `--demo` uses it, and a live run falls back to it when the feeds can't be reached, so a demo never depends on conference Wi-Fi.

This snapshot predates the Matcher, so it has no CPE or EPSS data and matching falls back to keywords. Refresh it on a machine with internet access to get exact matches and real EPSS scores:

```bash
python3 scripts/refresh_demo_snapshot.py --days 60 --limit 1500
```

---

## Roadmap to the demo

- [x] Week 1: portable config, one entry point, Docker, offline tests, database fixes
- [x] Week 2: precise product matching (NVD CPE data) and a patch priority score (CVSS + KEV + EPSS)
- [ ] Week 3: daily plain-English brief per business, hosted LLM option with Ollama fallback
- [ ] Week 4: one web app: pick your stack, see what to patch, get alerts
- [ ] Week 5: deploy and polish
- [ ] Week 6: rehearse and freeze

---

## License

MIT. See [LICENSE](LICENSE).
