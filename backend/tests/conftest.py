import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import db  # noqa: E402
from app.normalisation import format_utc  # noqa: E402

BASE = datetime(2026, 3, 14, 10, 0, 0, tzinfo=timezone.utc)


@pytest.fixture()
def conn(tmp_path):
    c = db.connect(tmp_path / "test.db")
    yield c
    c.close()


class Builder:
    """Builds normalised event dicts (as stored in the DB) for rule tests."""

    def __init__(self):
        self.n = 0
        self.events: list[dict] = []

    def add(self, offset_s: float, event_id: int, **kw) -> dict:
        self.n += 1
        ts = format_utc(BASE + timedelta(seconds=offset_s))
        ev = {"id": self.n, "ts": ts, "event_id": event_id, "username": None, "target_user": None,
              "source_ip": None, "hostname": "HOST1", "event_type": None, "process_name": None,
              "parent_process": None, "command_line": None, "status": None, "group_name": None,
              "base_severity": "info", "severity": "info"}
        ev.update(kw)
        self.events.append(ev)
        return ev

    def fail(self, offset_s, user="alice", ip="203.0.113.5", **kw):
        return self.add(offset_s, 4625, username=user, source_ip=ip, event_type="Logon Failure", status="Failure", **kw)

    def ok(self, offset_s, user="alice", ip="203.0.113.5", **kw):
        return self.add(offset_s, 4624, username=user, source_ip=ip, event_type="Logon Success", status="Success", **kw)

    def proc(self, offset_s, name, cmd="", parent=None, user="alice", host="HOST1"):
        return self.add(offset_s, 1, username=user, hostname=host, event_type="Process Creation",
                        process_name=name, command_line=cmd, parent_process=parent)


@pytest.fixture()
def build():
    return Builder()
