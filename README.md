# SentinelLogs – Security Log Analysis & Threat Detection Dashboard

A local, SOC-style console for analysing Windows Security and Sysmon-style logs. Upload CSV/JSON events, run four explainable detection rules, investigate alerts, track their status, and export PDF incident reports. Built as a cybersecurity portfolio project.

> **All bundled sample data is synthetic.** Attacker IPs use the reserved documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`); nothing in the samples is a real attack, and the UI labels it as such.

## Features

- **Log ingestion** – CSV, JSON, JSON Lines; encoding/delimiter detection; type/size validation; malformed rows counted, not fatal. Native `.evtx` is **not** supported (export first: `Get-WinEvent -Path x.evtx | Export-Csv x.csv`).
- **Normalisation** – one common event schema, UTC timestamps, event-ID-aware field mapping, original record preserved.
- **Detection (explainable rules)** – failed-login bursts, success after failures, suspicious process activity, account creation / privilege changes. Every alert stores its triggering events, window, entities, severity and the *reason* for that severity.
- **Alert investigation** – evidence, analyst interpretation, related-event timeline, recommended steps, notes, and status (New / Investigating / Resolved / False positive) persisted in SQLite.
- **Dashboards** – overview, security analytics, rule statistics (all computed from the loaded dataset).
- **Event Explorer** – search, filters, sorting, pagination, raw event viewer.
- **PDF reports** – per-alert and overall summary (ReportLab).
- **Local & safe by default** – binds to 127.0.0.1, no external calls, uploads never written to disk or executed.

## Architecture

```mermaid
flowchart LR
  U[Browser<br/>React + TS + Tailwind + Recharts] -->|/api JSON| API[FastAPI]
  API --> ING[ingestion.py<br/>validate + parse]
  ING --> NORM[normalisation.py<br/>common schema]
  NORM --> DB[(SQLite)]
  DB --> DET[detection/<br/>rules + engine]
  DET --> ALR[alerts.py<br/>dedupe + status]
  ALR --> DB
  DB --> ANA[analytics.py<br/>pandas]
  ALR --> REP[reporting.py<br/>ReportLab PDF]
  API --> ANA
  API --> REP
```

```
sentinellogs/
├── backend/
│   ├── app/
│   │   ├── main.py            FastAPI routes
│   │   ├── ingestion.py       upload validation + CSV/JSON parsing
│   │   ├── normalisation.py   common schema, timestamps, field mapping, ingest report
│   │   ├── detection/         config.py (thresholds) · rules.py (R001–R004) · engine.py
│   │   ├── alerts.py          persistence, duplicate handling, status/notes, timeline
│   │   ├── repository.py      datasets/events/settings SQL
│   │   ├── analytics.py       statistics (pandas)
│   │   ├── reporting.py       PDF reports
│   │   ├── pipeline.py        upload/sample → detect orchestration
│   │   └── db.py, config.py, describe.py
│   └── tests/                 pytest suite (139 tests)
├── frontend/                  React + TypeScript + Vite + Tailwind + Recharts
├── sample_data/               synthetic datasets + generator script
├── docs/LEARNING_GUIDE.md     how each part works (for study / interviews)
└── requirements.txt
```

## Installation (Windows)

Prerequisites: **Python 3.11+** and **Node.js 20+** (check with `python --version` and `node --version`).

```powershell
# 1. Backend (PowerShell, from the project folder)
cd sentinellogs
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked: Set-ExecutionPolicy -Scope Process Bypass
pip install -r requirements.txt
cd backend
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

```powershell
# 2. Frontend (a second PowerShell window)
cd sentinellogs\frontend
npm install
npm run dev
```

Open **http://localhost:5173**, go to *Log Upload & Parsing* and click **Load** on *Full demo*. API docs: http://127.0.0.1:8000/api/docs.

Optional single-process mode: `npm run build` in `frontend`, then run only the backend and open http://127.0.0.1:8000.

Optional environment variables: `SENTINEL_DB`, `SENTINEL_MAX_UPLOAD_MB` (default 25), `SENTINEL_MAX_EVENTS` (default 200000).

## Sample datasets (`sample_data/`)

| File | Content |
|---|---|
| `windows_security_sample.csv` | 227 Security-log style events: logons/logoffs, 4625 failures, 4720/4732 account changes, 4688 process creation |
| `sysmon_sample.json` | 363 Sysmon-style events: process create (ID 1), network (3), file (11), registry (13), DNS (22) |
| `full_demo_dataset.json` | Both combined (590 events) – produces 17 alerts |

Scenarios inside: a brute-force burst followed by a successful login from the same IP; a lock-out; failures then a login from a *different* IP; a password-spraying pattern; an encoded PowerShell launched by Word; certutil download; shadow-copy deletion; a new account added to Administrators; plus normal background activity and one-off typos that must **not** alert. Regenerate with `python sample_data/generate_samples.py` (seeded, reproducible).

## Detection rules

| ID | Rule | Fires when | Severity |
|---|---|---|---|
| R001 | Repeated failed logins | ≥5 failures (4625) for one account **or** one source IP inside 5 min | Medium; High at ≥8 failures or one source vs ≥3 accounts |
| R002 | Success after failures | 4624 for a targeted account ≤10 min after the last failure of an R001 cluster | High if same source IP; Medium if different/unknown |
| R003 | Suspicious process activity | Process-creation event matches the watch-list, a command-line regex, or Office→shell parent/child | Highest indicator; +1 level if ≥2 distinct indicators |
| R004 | Account / privilege change | 4720 account created; member added to a privileged group | Medium (create); High (privileged add or create→privileged add ≤30 min, merged into one alert) |

A process name or command pattern is an **indicator, not proof of malware**. All thresholds and lists are editable on the Settings page. See `docs/LEARNING_GUIDE.md` for details.

## Testing

```powershell
cd backend
pytest
```

Covers CSV/JSON parsing, timestamp normalisation, rule logic and boundaries, alert generation, duplicate handling, severity classification, status persistence, filters/pagination, security cases (disguised binaries, SQL-injection text, PDF markup injection) and report generation, and verifies the rules against the sample datasets. API route tests (`tests/test_api.py`) run automatically when `fastapi` and `httpx` are installed.

## Screenshots

Add your own after running the app:

| Overview | Alert investigation | Event Explorer |
|---|---|---|
| `docs/screenshots/overview.png` | `docs/screenshots/alert.png` | `docs/screenshots/events.png` |

## Limitations & future improvements

- Rule-based only; no baselining, ML, or cross-dataset correlation. No alert does **not** mean no attack.
- CSV/JSON only; no native EVTX, Wazuh or live Sysmon collection yet.
- Timestamps without a timezone are assumed UTC.
- Single local user; no authentication (by design – it binds to localhost).
- Ideas: EVTX parsing (`python-evtx`), Sigma-rule import, MITRE ATT&CK heat-map, GeoIP enrichment (offline DB), Wazuh/Elastic export ingestion, rule unit-test fixtures per technique, Docker packaging.

## Security notes

Uploads are size/extension/signature checked, held in memory, parsed as data only and never executed; SQL is parameterised; sort columns are allow-listed; PDF text is escaped; CORS is limited to localhost; application logs record counts and IDs only, never event content.
