"""One-line, human-readable descriptions of events (used in timelines and reports)."""
from __future__ import annotations


def describe_event(e: dict) -> str:
    eid = e.get("event_id")
    user = e.get("username") or "unknown user"
    target = e.get("target_user") or "unknown account"
    ip = e.get("source_ip")
    src = f" from {ip}" if ip else ""
    host = e.get("hostname")
    on = f" on {host}" if host else ""
    etype = e.get("event_type") or f"Event {eid}"

    if eid == 4625:
        return f"Failed logon for '{user}'{src}{on}"
    if eid == 4624:
        return f"Successful logon for '{user}'{src}{on}"
    if eid == 4740:
        return f"Account '{target if e.get('target_user') else user}' locked out{on}"
    if etype == "Process Creation":
        proc = e.get("process_name") or "unknown process"
        cmd = (e.get("command_line") or "").replace("\n", " ")
        parent = f" (parent: {e['parent_process']})" if e.get("parent_process") else ""
        cmd_part = f": {cmd[:140]}{'…' if len(cmd) > 140 else ''}" if cmd else ""
        return f"{proc} started by '{user}'{on}{parent}{cmd_part}"
    if eid == 4720:
        return f"Account '{target}' created by '{user}'{on}"
    if eid in (4728, 4732, 4756):
        grp = e.get("group_name") or "unknown group"
        return f"'{target}' added to group '{grp}' by '{user}'{on}"
    if eid in (4729, 4733):
        grp = e.get("group_name") or "unknown group"
        return f"'{target}' removed from group '{grp}' by '{user}'{on}"
    return f"{etype} (ID {eid}) – user '{user}'{src}{on}"
