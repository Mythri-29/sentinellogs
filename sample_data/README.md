# Sample data

**All records are synthetic.** Every record carries `DataOrigin: SYNTHETIC`. Attacker-like addresses come from the RFC 5737 documentation ranges, which never route on the internet; internal hosts are an invented lab (`LABCORP`, `192.168.56.0/24`).

Regenerate (deterministic): `python generate_samples.py`

Expected detections for `full_demo_dataset.json` (17 alerts):

| Rule | Alerts |
|---|---|
| R001 | jsmith burst (High, 9 failures) · mpatel (Medium, 6) · bwong (Medium, 6) · spray from 203.0.113.99 (High, 6 accounts) |
| R002 | jsmith same IP (High) · spray success on svc_backup (High) · bwong from different IP (Medium) |
| R003 | encoded PowerShell from Word (High) · vssadmin (High) · certutil, mimikatz.exe name, net user /add (Medium) · PsExec, schtasks (Low) |
| R004 | tempuser01 created (Medium) · bwong → Backup Operators (High) · svc_backup2 created + added to Administrators (High, merged) |
