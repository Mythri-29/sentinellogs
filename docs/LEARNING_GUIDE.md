# SentinelLogs Learning Guide

For study and interview preparation: what each module does, why each rule exists, what the fields mean, and how to read the results.

## 1. Modules

| Module | Job |
|---|---|
| `ingestion.py` | Treats uploads as untrusted text. Checks extension, size, magic bytes (rejects EXE/ZIP/PDF/EVTX disguised as logs), decodes UTF-8/UTF-16/Windows-1252, then parses CSV (pandas, delimiter auto-detected, bad lines counted) or JSON / JSON Lines. |
| `normalisation.py` | Maps many column spellings onto one schema, converts timestamps to UTC, validates IPs, strips control characters, labels event IDs, and builds the *ingestion report* (rejected rows, missing fields, warnings, which column was mapped to which field). |
| `detection/rules.py` | The four rules as plain Python functions. `config.py` holds every threshold; `engine.py` runs all rules and removes duplicates. |
| `alerts.py` | Saves alerts, guarantees re-running never duplicates them (unique fingerprint), keeps analyst status/notes, builds the investigation timeline. |
| `analytics.py` | Pandas aggregation for the dashboards. Nothing is hard-coded. |
| `reporting.py` | ReportLab PDFs; escapes all log-derived text. |

## 2. How parsing works

1. **Validate** – `.csv/.json/.jsonl/.ndjson` only, ≤25 MB, content must be text.
2. **Parse** – each row/object becomes a raw record (dict). Nested JSON (e.g. Winlogbeat `winlog.event_data.*`) is flattened; shallow keys win.
3. **Normalise** – keys are compared lower-case without punctuation (`Source IP` = `source_ip` = `SourceIp`). A record is *valid* only with a parseable timestamp and numeric event ID. Everything else is optional and counted when missing.
4. **Preserve** – the full original record is stored as JSON in `raw`.

Timestamps: ISO-8601 (Z/offsets/7-digit Windows fractions), epoch seconds/ms, `MM/DD/YYYY hh:mm:ss AM/PM` and a few more → stored as `2026-03-14T10:42:10.000Z`. Values with no timezone are **assumed UTC** and counted as a warning. Ambiguous dates like `03/04/2026` are read month-first and flagged.

## 3. Event fields (and why the mapping is event-ID-aware)

| Field | Meaning |
|---|---|
| **EventID** | What happened. 4624 logon success · 4625 logon failure · 4634 logoff · 4672 special privileges assigned · 4688 process created · 4720 account created · 4732 member added to local group · 4740 account locked out · Sysmon 1 process create · 3 network connection · 11 file created · 13 registry value set · 22 DNS query. |
| **SubjectUserName** | *Who did it* (the account performing the action). For logons it is often the machine account (`HOST$`). |
| **TargetUserName** | *Who it was done to.* In 4624/4625 this is the account logging on – so it becomes `username`. In 4720 it is the new account. In 4732 it is the **group name** and `MemberName` is the added member. |
| **IpAddress / SourceIp** | Where the logon attempt came from. `-` means not applicable (console logon). |
| **LogonType** | 2 interactive · 3 network · 10 remote desktop. |
| **Status** | Failure code on 4625, e.g. `0xC000006D` (bad username/password), `0xC000006A` (wrong password). |
| **Image / NewProcessName** | Executable that started. `ParentImage` shows what launched it. |
| **CommandLine** | Arguments – usually the most revealing field for process analysis. |

Usernames are lower-cased and the `DOMAIN\` prefix removed so `CORP\JSmith` and `jsmith` group together.

## 4. Why each rule exists

- **R001 Repeated failed logins** (T1110 Brute Force). Password guessing creates many 4625s quickly. Grouping by account catches targeted guessing; grouping by IP catches one source spraying many accounts. If both views contain the same events, only one alert is kept.
- **R002 Success after failures** (T1078 Valid Accounts). Failures alone only mean someone tried; a success afterwards means a guess may have worked. Same source IP raises the concern; a different IP may be the real user.
- **R003 Suspicious process activity** (T1059 etc.). Attackers use built-in tools ("living off the land"): encoded PowerShell, `certutil -urlcache`, `vssadmin delete shadows`, Office spawning shells. The rule is a transparent watch-list – **not** proof of malware. Admins also use PsExec and schtasks; that is why those are *low*.
- **R004 Account / privilege change** (T1136, T1098). Persistence often means creating an account and adding it to Administrators. Creation alone is medium; privileged group membership is high; both within 30 minutes become one merged high alert.

## 5. How severity is assigned

Severity is a documented formula, stored with every alert as `severity_reason`:

- R001: Medium at threshold; **High** at ≥8 failures or one source against ≥3 accounts.
- R002: **High** if the success shares the failures' source IP; Medium if different or unknown.
- R003: highest matched indicator; raised one level when ≥2 independent indicators match.
- R004: Medium for account creation; High for privileged group changes.

Event severity (the dashboard chart) starts from the event type and is raised to the severity of any alert the event triggered.

## 6. Interpreting results

1. Read the **evidence** bullets – counts, window, entities.
2. Read **why this severity**.
3. Walk the **timeline** (red dots = triggering events; grey = other activity by the same user/IP in ±5 min). Did a logon success or a process launch follow?
4. Decide: mark *Investigating*, write notes, then *Resolved* or *False positive*.
5. Export the PDF.

False positives are normal: mistyped passwords, service accounts with expired credentials, vulnerability scanners, admin tools. Absence of alerts does not mean absence of attacks.

## 7. Interview talking points

- Why UTC normalisation matters for correlation across hosts.
- Why dedupe uses a fingerprint of rule + triggering event IDs.
- Trade-offs of thresholds: lower = more false positives.
- Why a process name alone is weak evidence, and what you would add (hash, signer, parent, network activity).
- What you would add next: Sigma rules, EVTX parsing, baselining.
