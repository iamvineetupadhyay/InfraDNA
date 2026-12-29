"""Isolated schedule, privacy and change inbox tests. No SSH or Docker access."""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from test_inventory import sample
from typer.testing import CliRunner

from infradna import jobs, scheduler
from infradna.activity import activity, failure, mark_seen
from infradna.api import api
from infradna.cli import app
from infradna.scheduler import Schedule, change_schedule, configure, schedules, tick
from infradna.store import Profile, database, history, register, save
from infradna.transport import AuthenticationError


@pytest.fixture(autouse=True)
def folder(monkeypatch, tmp_path):
    monkeypatch.setenv("INFRADNA_HOME", str(tmp_path))
    monkeypatch.setenv("INFRADNA_LIMIT", "1000")
    register(Profile(id="qa", host="example.invalid", user="ops", key="PRIVATE_PATH"))
    register(Profile(id="other", host="another.invalid", user="ops"))


def snapshot(host="qa", port=8080, **kw):
    s = sample(port=port, **kw)
    s.host_id = host
    s.assets = {k.replace("local:", host + ":", 1): a for k, a in s.assets.items()}
    for e in s.relationships:
        e.source_id = e.source_id.replace("local:", host + ":", 1)
        e.target_id = e.target_id.replace("local:", host + ":", 1)
    return s


def wait(queue):
    for _ in range(250):
        if not queue.active():
            return
        time.sleep(0.02)
    pytest.fail("Timed out waiting for a mock scan")


def test_ledger_same_scope_and_bounded_read():
    first = snapshot()
    save(first)
    save(snapshot("other"))
    save(snapshot(proxy=True))
    assert not activity()["alerts"]
    second = snapshot(port=9090)
    save(second, scheduled=True)
    (event,) = activity()["alerts"]
    assert (
        event["baseline"] == first.snapshot_id
        and event["snapshot"] == second.snapshot_id
    )
    assert event["scheduled"] and not event["seen"] and event["changed"]
    assert "9090" not in json.dumps(event)
    assert "PRIVATE_PATH" not in json.dumps(activity())
    save(snapshot(port=9090))
    assert len(activity()["alerts"]) == 1
    failure("other", True)
    failure("other", True)
    mark_seen(event["seq"])
    new, old = activity()["alerts"]
    assert old["seen"] and not new["seen"]
    assert CliRunner().invoke(app, ["delete", first.snapshot_id]).exit_code == 0
    assert activity()["alerts"][-1]["baseline"] is None
    assert CliRunner().invoke(app, ["delete", second.snapshot_id]).exit_code == 0
    assert len(activity()["alerts"]) == 1


def test_coverage_does_not_invent_removals():
    save(snapshot())
    for _ in range(2):
        s = snapshot()
        s.collector_status["docker"] = "partial"
        save(s)
    (alert,) = activity()["alerts"]
    assert alert["kind"] == "coverage" and alert["uncertain"] and alert["removed"] == 0


def test_previous_version_upgrade():
    s = snapshot()
    with database() as db:
        db.execute(
            "INSERT INTO snapshots VALUES(?,?,?)",
            (s.snapshot_id, "qa", s.model_dump_json()),
        )
    save(snapshot(port=9090))
    assert activity()["alerts"][0]["baseline"] == s.snapshot_id
    assert len(history("qa")) == 2


def test_pause_resume_no_replay_and_docker_consent(monkeypatch):
    seen = []

    def collect(p, collectors, *args, **kwargs):
        assert not kwargs.get("privileged_owners")
        seen.append((p.id, collectors))
        return snapshot()

    monkeypatch.setattr(jobs, "collect", collect)
    plan = Schedule(
        profile="qa", minutes=5, collectors=["docker", "network"], docker=True
    )
    assert configure(plan, now=100) == 400
    q = jobs.Queue()
    try:
        tick(q, 399)
        change_schedule("qa", "pause")
        tick(q, 3000)
        assert not seen and not history()
        change_schedule("qa", "resume")
        assert schedules()[0]["next_run"] > time.time()
        configure(plan, now=100)
        tick(q, 3000)
        wait(q)
        tick(q, 3001)
        assert schedules()[0]["next_run"] == 3100
        assert seen == [("qa", ["docker", "network"])]
        assert activity()["latest"]["qa"]["scheduled"]
        change_schedule("qa", "remove")
        assert not schedules() and len(history()) == 1
    finally:
        q.shutdown()


def test_busy_target_and_racing_workers(monkeypatch):
    gate = threading.Event()
    entered = threading.Event()

    def collect(p, *args, **kwargs):
        entered.set()
        gate.wait(3)
        return snapshot()

    monkeypatch.setattr(jobs, "collect", collect)
    configure(Schedule(profile="qa", minutes=5), now=1)
    a, b = jobs.Queue(), jobs.Queue()
    try:
        a.start(jobs.ScanRequest(profile="qa"), scheduler.target("qa"))
        assert entered.wait(2)
        tick(a, 302)
        assert schedules()[0]["next_run"] == 301
        gate.set()
        wait(a)
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda q: tick(q, 302), (a, b)))
        wait(a)
        wait(b)
        assert schedules()[0]["next_run"] == 601
        assert len(history()) == 2
    finally:
        gate.set()
        a.shutdown()
        b.shutdown()


def test_background_failure_no_sensitive_detail(monkeypatch):
    def fail(*args, **kwargs):
        raise AuthenticationError("PRIVATE_PATH")

    monkeypatch.setattr(jobs, "collect", fail)
    configure(Schedule(profile="qa", minutes=60), now=1)
    with TestClient(api, base_url="http://127.0.0.1") as client:
        for _ in range(120):
            if activity()["alerts"]:
                break
            time.sleep(0.025)
        client.headers.update({"X-InfraDNA-Token": api.state.token})
        result = client.get("/api/v1/fleet")
        assert result.json()["scheduler"] == "on"
        assert result.json()["alerts"][0]["kind"] == "failed"
        assert "PRIVATE_PATH" not in result.text
        assert not history()


def test_read_only_and_anonymous_sessions(monkeypatch):
    monkeypatch.setitem(api.state._state, "read_only", True)
    configure(Schedule(profile="qa", minutes=5), now=1)
    with TestClient(api, base_url="http://127.0.0.1") as client:
        for path in (
            "session",
            "fleet",
            "alerts",
            "schedules",
            "snapshots",
            "hosts",
            "scans/x",
            "snapshots/x/export",
        ):
            assert client.get("/api/v1/" + path).status_code == 403
        client.headers.update(
            {"X-InfraDNA-Token": api.state.token, "Origin": "http://127.0.0.1"}
        )
        assert client.get("/api/v1/fleet").json()["scheduler"] == "off"
        for path in ("schedules/qa/pause", "scans", "alerts/1/read"):
            assert client.post("/api/v1/" + path, json={}).status_code == 403
        assert schedules()[0]["next_run"] == 301


def test_schedule_guard_and_inbox_api():
    base = "http://127.0.0.1"
    with TestClient(api, base_url=base) as client:
        client.headers.update({"X-InfraDNA-Token": api.state.token, "Origin": base})
        url = "/api/v1/schedules"
        plan = {"profile": "qa", "minutes": 60}
        for invalid in (
            {"minutes": 0},
            {"minutes": True},
            {"minutes": 43201},
            {"privileged_owners": True},
            {"collectors": []},
            {"collectors": ["docker"]},
            {"docker": True},
            {"collectors": ["system", "system"]},
            {"first_run": 1},
            {"profile": "missing"},
        ):
            assert client.post(url, json={**plan, **invalid}).status_code in (
                400,
                404,
                422,
            )
        assert not schedules()
        assert client.post(url, json=plan).status_code == 200
        assert client.post(url + "/qa/pause", json={}).status_code == 200
        assert not client.get(url).json()[0]["enabled"]
        failure("qa", False)
        failure("other", False)
        alerts = "/api/v1/alerts"
        seq = client.get(alerts).json()[0]["seq"]
        assert client.post(f"{alerts}/{seq}/read", json={}).status_code == 200
        assert [a["seen"] for a in client.get(alerts).json()] == [1, 0]
        assert (
            client.post(f"{alerts}/{seq}/read?through=true", json={}).status_code == 200
        )
        assert all(a["seen"] for a in client.get(alerts).json())


def test_cli_round_trip():
    runner = CliRunner()
    for args in (
        ["set", "qa", "--minutes", "60"],
        ["list"],
        ["pause", "qa"],
        ["resume", "qa"],
        ["remove", "qa"],
    ):
        assert runner.invoke(app, ["schedule", *args]).exit_code == 0
    failure("qa", False)
    seq = json.loads(runner.invoke(app, ["alerts", "--unread"]).stdout)[0]["seq"]
    assert (
        json.loads(
            runner.invoke(app, ["alerts", "--unread", "--read", str(seq)]).stdout
        )
        == []
    )
