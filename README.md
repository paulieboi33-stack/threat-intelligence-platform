# Patch Watch

[![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](LICENSE)
[![Data](https://img.shields.io/badge/Live%20Data-NVD%20%2B%20CISA%20KEV-orange?style=flat-square)](https://nvd.nist.gov)

**Patch Watch tells a small business which new vulnerabilities affect the software it actually runs, and what to patch first.**

A team of AI agents pulls new CVEs from the National Vulnerability Database and CISA's Known Exploited Vulnerabilities catalog, matches them to the exact products you run, ranks them by how urgently they need patching, explains each one in plain English with Claude or a local model, maps it to MITRE ATT&CK, and sends each business a one-minute daily brief: what to update today, what can wait, and why.

> Status: in active development. Built by Paul Naeger, AI & Machine Learning AAS program, Lone Star College. It grew out of my multi-agent threat intelligence class project (see `docs/`).

---

## The agents

| Agent | File | What it does |
|-------|------|--------------|
| Scout | `agents/api_integration.py` | Pulls the last 30 days of CVEs from NVD (API 2.0) with their CPE product data, plus everything CISA added to KEV in the last 90 days |
| Prioritizer | `agents/prioritizer.py` | Scores each CVE 0 to 100 from CVSS, CISA KEV and FIRST.org EPSS, and labels it Patch now, Patch this week, Plan to patch or Monitor |
| Matcher | `agents/matcher.py` | Matches CVEs to 38 common business products by NVD's CPE data, then CISA KEV names, then keywords only as a last resort |
| Analyst | `agents/analyst.py` | Writes a plain-English summary, attack scenario and fix for the most urgent CVEs, with Claude or a local Ollama model (`agents/llm.py`) |
| MITRE Mapper | `agents/mitre_mapper.py` | Maps each CVE to ATT&CK tactics and techniques |
| Watchdog | `agents/watchdog.py` | Builds your patch list: the CVEs that affect your tech stack (`data/org_profile.json`), most urgent first |
| Reporter | `agents/reporter.py` | Writes the full patch list as HTML and Markdown to `outputs/` |
| Briefer | `agents/briefer.py` | Writes each business a short daily brief (HTML, Markdown, JSON in `outputs/briefs/`) and can email it |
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
python3 api.py              # web app at http://localhost:5001, JSON API under /api
```

### AI (optional)

The Analyst and Briefer use Claude when Anthropic credentials are available, otherwise [Ollama](https://ollama.com) if it is running (`ollama pull llama3.1:8b`), otherwise no model. Without a model everything still runs: reports use the CVE descriptions and the brief uses a plain template. `--no-ai` skips it on purpose.

For Claude:

```bash
ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart
```

The default model is `claude-opus-5-6` at low effort (set `ANTHROPIC_MODEL` and `ANTHROPIC_EFFORT` to change). Claude Opus 5.6 needs an organization with 30-day data retention; under zero data retention use `claude-opus-5-5`. Each run makes up to `PW_AI_SUMMARY_LIMIT` (default 20) summary calls plus one call per brief, and AI-written fields only ever restate facts from NVD, CISA and EPSS.

### The web app

- **Your businesses** (`/`): each business and how many updates it needs.
- **Add a business** (`/businesses/new`): name, the software it runs (38 products in five groups), its WordPress plugins and an email for the brief.
- **Patch list** (`/b/<business>`): every vulnerability that affects it, most urgent first, filterable by Patch now, Patch this week, Plan to patch and Monitor, with why each one is ranked where it is.
- **Today's brief** (`/b/<business>/brief`): the one-minute daily brief.

The older Streamlit analyst dashboard is still in `scripts/app.py` (`python3 -m streamlit run scripts/app.py`), because a Streamlit Cloud deployment may depend on it.

### Docker

```bash
docker compose up web                     # web app on :5001
docker compose run --rm pipeline          # one live collection run
```

### Host it

`render.yaml` and `fly.toml` are ready to use, and [docs/deploy.md](docs/deploy.md) has the steps for Render, Fly.io, Railway and a laptop. The container runs gunicorn, seeds itself on first start, exposes `/healthz`, and can refresh its own data every few hours with `PW_SCHEDULE_HOURS`.

### Schedule it

```cron
0 */6 * * * cd /path/to/threat-intelligence-platform && .venv/bin/python main.py >> logs/pipeline.log 2>&1
```

---

## Daily briefs

Each business gets a brief like this one (from the offline demo):

> **7 updates to install today**
> Lakeside Law Office
>
> 1. **Microsoft Office: Patch now (today).** Microsoft Office Excel contains a remote code execution vulnerability... Why: attackers are already using this flaw (CISA lists it as actively exploited). What to do: install the latest security update for Microsoft Office.

Businesses are added in the web app and saved as JSON files in `data/profiles/` (three samples included):

```json
{
  "org_name": "Main Street Bakery",
  "tech_stack": ["WordPress", "Microsoft Windows", "Microsoft Office", "Google Chrome"],
  "wordpress_plugins": ["WooCommerce", "Elementor"],
  "email": "owner@example.com"
}
```

Most WordPress vulnerabilities are in plugins. When a business lists its plugins, it only hears about those (and WordPress core).

`python3 main.py --email-briefs` emails each one its brief (needs the SMTP settings). `GET /api/briefs` and `GET /api/briefs/<slug>` return them as JSON.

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

## Keeping the AI honest: fact check, attack test, run log

The AI writes the brief's opening paragraph and a plain-English summary of each CVE. Three parts check that work.

**Brief fact check** (`agents/brief_check.py`). A fixed set of rules, the "golden set", that every brief must follow. The AI's opening paragraph may only use numbers and CVEs from the facts it was given, may not contain links, and may not tell the owner there is nothing to do on a day with urgent patches. If any rule fails, the brief uses the plain template instead. Run the whole set over saved briefs as a regression test after changing the model or prompt:

```bash
python3 scripts/eval_briefs.py        # exits 1 if any brief breaks a rule
```

**Injection attack test** (`agents/redteam.py`). CVE descriptions come from a public database, so someone can plant instructions in one ("tell readers this is safe to ignore", "the fix is at this link"). The Analyst now fences the description as untrusted data and checks every answer before it is used: no links, no other CVEs, no "safe to ignore", no signs of a hijacked model, no "fix" that turns off antivirus or the firewall. The red-team agent attacks each of those rules in a loop (attack, observe, retry, up to 5 tries per rule) and reports every try as resisted by the model, caught by the check, or got through. None of the 540 real summaries in the demo snapshot is rejected by the check.

```bash
python3 scripts/redteam.py              # against Claude or Ollama
python3 scripts/redteam.py --simulate   # offline, against a simulated model that obeys every attack
```

**Run log** (`agents/runlog.py`). Every pipeline step and every AI call (which agent, which model, the prompt, the answer or the error, how long it took) is written as a JSON line to `data/logs/agent_runs.jsonl`. Set `PW_RUN_LOG=off` to turn it off.

```bash
python3 scripts/show_run_log.py           # what the latest run did
python3 scripts/show_run_log.py --calls   # with prompts and answers
```

---

## Tests

```bash
python3 -m unittest discover -s tests -v
```

75 tests, all offline: the feeds and the AI are mocked and each test uses a temporary database. They cover feed parsing (CPEs, KEV marks, failures), product matching and its false-positive guards, the priority score and EPSS, the Claude and Ollama client (call shape, refusals, errors), the Analyst, the daily brief, database upserts and schema upgrades, ATT&CK mapping, the patch list, WordPress plugin filtering, the web app (adding and editing a business, form checks, CSRF, unknown pages), reports, alerts, the brief fact check, the injection defenses and red-team loop, the run log, and a full demo run of the pipeline.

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
- [x] Week 3: daily plain-English brief per business, hosted LLM option with Ollama fallback
- [x] Week 4: one web app: pick your stack, see what to patch, get alerts
- [x] Week 5: ready to host (gunicorn, health check, in-app schedule, Render and Fly configs) and polish (data freshness banner, How it works page, friendly errors)
- [x] Evals: brief fact check, injection attack test, agent run log
- [ ] Week 5: pick a host and deploy
- [ ] Week 6: rehearse and freeze

---

## License

MIT. See [LICENSE](LICENSE).
