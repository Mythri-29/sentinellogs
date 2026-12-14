"""API route tests. Skipped automatically unless fastapi and httpx are installed."""
import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_DB", str(tmp_path / "api.db"))
    from app.main import app
    return TestClient(app)


def test_health_and_empty_state(client):
    assert client.get("/api/health").json()["local_only"] is True
    assert client.get("/api/datasets").json() == []
    assert client.get("/api/analytics/overview").json() == {"empty": True}
    assert client.get("/api/events").json()["total"] == 0


def test_full_flow(client):
    r = client.post("/api/samples/full_demo/load")
    assert r.status_code == 200
    ds = r.json()["dataset"]["id"]
    alerts = client.get("/api/alerts", params={"dataset_id": ds}).json()
    assert alerts["total"] == 17
    aid = alerts["items"][0]["id"]
    d = client.get(f"/api/alerts/{aid}").json()
    assert d["timeline"] and d["alert"]["recommendations"]
    p = client.patch(f"/api/alerts/{aid}", json={"status": "investigating", "notes": "checking"})
    assert p.status_code == 200 and p.json()["status"] == "investigating"
    assert client.patch(f"/api/alerts/{aid}", json={"status": "bogus"}).status_code == 400
    assert client.get("/api/events", params={"dataset_id": ds, "event_id": 4625}).json()["total"] == 40
    ov = client.get("/api/analytics/overview", params={"dataset_id": ds}).json()
    assert ov["totals"]["events"] == 590
    pdf = client.get(f"/api/reports/alert/{aid}")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    assert client.get("/api/reports/summary", params={"dataset_id": ds}).content.startswith(b"%PDF")


def test_upload_validation(client):
    ok = client.post("/api/datasets/upload", files={"file": ("a.csv", b"Timestamp,EventID,User\n2026-03-14T10:00:00Z,4624,bob\n")})
    assert ok.status_code == 200
    assert client.post("/api/datasets/upload", files={"file": ("a.exe", b"MZ....")}).status_code == 415
    assert client.post("/api/datasets/upload", files={"file": ("a.csv", b"")}).status_code == 400
    assert client.post("/api/datasets/upload", files={"file": ("a.csv", b"MZ\x90\x00junk")}).status_code == 415
    assert client.post("/api/samples/..%2F..%2Fetc/load").status_code in (404, 400)


def test_settings_validation(client):
    assert client.put("/api/settings/detection", json={"failed_login_threshold": 0}).status_code == 422
    assert client.put("/api/settings/detection", json={"failed_login_threshold": 3}).json()["failed_login_threshold"] == 3
    assert client.post("/api/settings/detection/reset").json()["failed_login_threshold"] == 5
