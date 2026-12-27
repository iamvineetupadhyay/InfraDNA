import io
import json
import subprocess
import time
from threading import Event

import pytest
import yaml
from fastapi.testclient import TestClient
from test_inventory import sample
from typer.testing import CliRunner

from infradna import jobs, transport
from infradna.api import api
from infradna.cli import app
from infradna.output import render
from infradna.scan import clean, collect
from infradna.store import Profile, compare, get, history, register, save


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("INFRADNA_HOME", str(tmp_path))


@pytest.fixture
def client():
    with TestClient(api, base_url="http://127.0.0.1:9090") as c:
        c.headers.update(
            {"Origin": "http://127.0.0.1:9090", "X-InfraDNA-Token": api.state.token}
        )
        yield c


@pytest.mark.parametrize(
    "field,bad",
    [
        ("X-InfraDNA-Token", "invalid"),
        ("Origin", "http://127.0.0.1:9091"),
        ("Origin", "null"),
        ("Host", "attacker.example"),
        ("Sec-Fetch-Site", "cross-site"),
        ("Origin", ""),
    ],
)
def test_reject_untrusted(client, field, bad):
    r = client.post(
        "/api/v1/hosts",
        json={"id": "test", "host": "demo.test", "user": "ops"},
        headers={field: bad},
    )
    assert r.status_code == 403
    assert set(r.json()) == {"request_id", "code", "message"}
    assert client.get("/api/v1/hosts").json() == []


@pytest.mark.parametrize(
    "payload",
    [
        {"host": "demo.test"},
        {"command": "CANARY"},
        {"profile": "absent"},
        {"profile": "test", "collectors": ["docker"]},
        {"profile": "test", "collectors": ["unknown"]},
        {"profile": "test", "total": 9999},
        {"profile": "test", "key": "CANARY"},
    ],
)
def test_untrusted_requests(client, payload):
    register(Profile(id="test", host="demo.test", user="ops"))
    r = client.post("/api/v1/scans", json=payload)
    assert r.status_code in (404, 422)
    assert "CANARY" not in r.text


def test_create_profile(client):
    payload = {"id": "lab", "host": "demo.test", "user": "ops"}
    path = "/api/v1/hosts"
    assert client.post(path, json={**payload, "key": "CANARY"}).status_code == 400
    assert client.post(path, json={**payload, "user": "-bad"}).status_code == 422
    assert client.post(path, json=payload).status_code == 201
    assert client.post(path, json=payload).status_code == 409
    assert client.get(path).json() == [dict(payload, port=22)]


def wait_for_job(c, path):
    for _ in range(100):
        job = c.get(path).json()
        if job["status"] in {"failed", "completed", "partial", "cancelled"}:
            return job
        time.sleep(0.02)
    pytest.fail("Worker did not finish")


def test_cancel(client, monkeypatch):
    entered = Event()

    def fake(*args, progress, cancel):
        progress("system", "running")
        entered.set()
        cancel.wait(4)
        raise transport.Cancelled

    monkeypatch.setattr(jobs, "collect", fake)
    register(Profile(id="test", host="demo.test", user="ops"))
    path = "/api/v1/scans"
    r = client.post(path, json={"profile": "test"})
    assert r.status_code == 202 and entered.wait(2)
    assert client.post(path, json={"profile": "test"}).status_code == 409
    register(Profile(id="second", host="second.test", user="ops"))
    queued = client.post(path, json={"profile": "second"}).json()
    assert queued["status"] == "queued"
    assert client.delete(path + "/" + queued["id"]).json()["status"] == "cancelled"
    job = path + "/" + r.json()["id"]
    assert client.get(job).json()["collectors"]["system"] == "running"
    assert client.delete(job).status_code == 200
    assert wait_for_job(client, job)["status"] == "cancelled"
    assert not history()


def test_owner_check_is_request_scoped(client, monkeypatch):
    seen = []

    def fake(profile, selected, *_, privileged_owners=False, **kwargs):
        seen.append(privileged_owners)
        return collect(
            profile,
            selected,
            runner=lambda _, args, timeout: "[]" if args[0] == "ip" else "",
        )

    register(Profile(id="lab", host="demo.test", user="ops"))
    monkeypatch.setattr(jobs, "collect", fake)
    body = {"profile": "lab", "collectors": ["network"]}
    path = "/api/v1/scans"
    assert (
        client.post(path, json={**body, "privileged_owners": "true"}).status_code == 422
    )
    assert (
        client.post(
            path, json={**body, "privileged_owners": True, "command": "other"}
        ).status_code
        == 422
    )
    for fields in ({"privileged_owners": True}, {}):
        r = client.post(path, json={**body, **fields})
        assert r.status_code == 202
        assert (
            wait_for_job(client, path + "/" + r.json()["id"])["status"] == "completed"
        )
    assert (
        seen == [True, False]
        and "privileged_owners" not in client.get("/api/v1/hosts").text
    )


def test_job_success(client, monkeypatch):
    def fake(profile, selected, timeout, total, progress, cancel):
        return collect(profile, selected, runner=lambda *_: "", progress=progress)

    monkeypatch.setattr(jobs, "collect", fake)
    register(Profile(id="lab", host="demo.test", user="ops"))
    path = "/api/v1/scans"
    r = client.post(path, json={"profile": "lab", "collectors": ["services", "system"]})
    job = wait_for_job(client, path + "/" + r.json()["id"])
    assert job["status"] == "partial" and job["warnings"]
    assert get(job["snapshot_id"]).host_id == "lab"


@pytest.mark.parametrize(
    "v",
    [
        "ghp_CANARY",
        "API_KEY=CANARY",
        "token:CANARY",
        "x://user:CANARY@db",
        "BEGIN PRIVATE KEY CANARY",
        "CANARY\nline",
        "Bearer CANARY",
    ],
)
def test_sensitive_fields(v):
    assert clean(v) == "[redacted]"


def test_fake_config_redaction_and_evidence(tmp_path):
    def fake(_, args, timeout):
        if args[0] == "sh":
            return "site\nupstream app\nmember web:80\nend\nblock\nserver_name www.test\nlocation /api\npass app\nend\nend\nunsupported\npass https://CANARY@test"
        return {
            "hostname": "staging",
            "uname": "6",
            "cat": 'PRETTY_NAME="secret=CANARY"',
        }[args[0]]

    s = collect(None, ["nginx", "system"], runner=fake)
    assert s.collector_status["nginx"] == "partial"
    assert {"forwards", "balances"} <= {
        e.kind for e in s.relationships if e.confidence == "configured"
    }
    save(s)
    assert b"CANARY" not in (tmp_path / "inventory.db").read_bytes()
    for fmt in ["json", "markdown", "mermaid", "compose"]:
        assert "CANARY" not in render(s, fmt)


def test_refs_and_volatile_data():
    old = sample()
    fresh = sample()
    fresh.observations["uptime_seconds"] = 1000
    assert compare(old, fresh) == []
    fresh.assets.pop("local:host:host")
    fresh.relationships = [e for e in fresh.relationships if e.kind != "has"]
    fresh.collector_status["system"] = "timeout"
    assert all(c["operation"] == "unknown" for c in compare(old, fresh))
    with pytest.raises(ValueError):
        fresh.host_id = "other"
        compare(old, fresh)


def test_compose_review_inputs():
    s = sample()
    a = next(a for a in s.assets.values() if a.type == "container")
    digest = "example/web@sha256:" + "b" * 64
    a.attributes.update(
        digest=digest,
        mounts=[["bind", "/sensitive/location", "/data", False]],
        ports=["::1:8080:80/tcp", "invalid"],
    )
    text = render(s, "compose")
    service = yaml.safe_load(text)["services"]["web"]
    assert service["image"] == digest and "/sensitive/location" not in text
    assert service["environment"]["DATABASE_URL"].startswith("$" + "{")
    assert service["ports"] == ["[::1]:8080:80/tcp"]
    assert not service["volumes"][0]["bind"]["create_host_path"]
    assert "unresolved" in text


def test_atomic_and_limit(monkeypatch):
    monkeypatch.setenv("INFRADNA_LIMIT", "1")
    s = sample()
    save(s)
    with pytest.raises(ValueError):
        save(sample())
    broken = sample()
    broken.assets.clear()
    with pytest.raises(ValueError):
        save(broken)
    assert len(history()) == 1
    assert CliRunner().invoke(app, ["delete", s.snapshot_id]).exit_code == 0
    assert not history()


def test_unexpected_fields_never_stored():
    s = sample()
    next(a for a in s.assets.values() if a.type == "container").attributes["Env"] = [
        "PASSWORD=CANARY"
    ]
    with pytest.raises(ValueError):
        save(s)
    assert not history()


def test_selected_key_is_opaque_and_single_use(tmp_path, monkeypatch, client):
    from infradna import connect
    from infradna.store import profiles

    key = tmp_path / "test.pem"
    key.write_text("CANARY")
    monkeypatch.setattr(connect, "choose_path", lambda: str(key))
    monkeypatch.setattr(connect, "execute", lambda p, args, t: "host")
    choice = client.post("/api/v1/key-selection", json={}).json()
    assert set(choice) == {"selection", "filename"}
    data = {
        "id": "prod",
        "host": "srv.test",
        "user": "ubuntu",
        "selection": choice["selection"],
    }
    assert client.post("/api/v1/connections", json=data).status_code == 200
    assert profiles()["prod"].key == str(key)
    assert "test.pem" not in client.get("/api/v1/hosts").text
    assert b"CANARY" not in (tmp_path / "inventory.db").read_bytes()
    assert (
        client.post("/api/v1/connections", json={**data, "id": "again"}).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/connections", json={**data, "update": True, "selection": None}
        ).status_code
        == 200
    )
    assert profiles()["prod"].key is None


def test_key_selection_and_login_fail_closed(client, monkeypatch):
    from infradna import connect
    from infradna.store import profiles

    def fail(*args):
        raise transport.HostVerificationError("CANARY")

    monkeypatch.setattr(connect, "choose_path", lambda: "")
    monkeypatch.setattr(connect, "execute", fail)
    assert (
        client.post(
            "/api/v1/key-selection", json={}, headers={"X-InfraDNA-Token": "unknown"}
        ).status_code
        == 403
    )
    assert client.post("/api/v1/key-selection", json={}).json() == {"selection": None}
    data = {"id": "trial", "host": "host.test", "user": "ubuntu"}
    assert (
        client.post("/api/v1/connections", json={**data, "key": "CANARY"}).status_code
        == 400
    )
    r = client.post("/api/v1/connections", json=data)
    assert r.status_code == 400 and "CANARY" not in r.text and "ED25519" in r.text
    assert not profiles()


def test_retry_limit():
    calls = []

    def down(*args):
        calls.append(args)
        raise ConnectionError

    s = collect(None, ["system", "resources", "network", "docker"], runner=down)
    assert len(calls) == 2
    assert set(s.collector_status.values()) == {"connection failed"}


@pytest.mark.parametrize("timeout", [True, False])
def test_transport_limits(monkeypatch, timeout):
    killed = Event()

    class Fake:
        def __init__(self, *a, **kw):
            self.stdout = io.BytesIO(b"" if timeout else b"CANARY" * 20)
            self.stderr = io.BytesIO()
            self.returncode = 0

        def wait(self, timeout=None):
            if timeout is not None and not killed.is_set():
                raise subprocess.TimeoutExpired("command", timeout)

        def kill(self):
            killed.set()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    monkeypatch.setattr(transport, "LIMIT", 32)
    monkeypatch.setattr(subprocess, "Popen", Fake)
    with pytest.raises(TimeoutError if timeout else OverflowError):
        transport.execute(
            Profile(id="demo", host="lab.test", user="ops"), ["hostname"], 0.05
        )
    assert killed.is_set()


@pytest.mark.parametrize(
    "args", [["--local"], ["--profile", "demo", "--collectors", "services"]]
)
def test_cli_owner_check_requires_remote_network(args):
    result = CliRunner().invoke(app, ["scan", *args, "--privileged-owners"])
    assert result.exit_code == 2
    assert "requires an SSH profile" in result.output


def test_parallel_cli(monkeypatch):
    from infradna import cli

    runner = CliRunner()
    for name in ("one", "two"):
        assert (
            runner.invoke(
                app, ["host", "add", name, "--host", name + ".test", "--user", "ops"]
            ).exit_code
            == 0
        )
    monkeypatch.setattr(
        cli,
        "collect",
        lambda p, selected, *_: collect(p, selected, runner=lambda *_: ""),
    )
    r = runner.invoke(
        app,
        [
            "scan",
            "--profile",
            "one",
            "--profile",
            "two",
            "--parallel",
            "2",
            "--collectors",
            "services",
            "--json",
        ],
    )
    assert r.exit_code == 0
    assert {json.loads(row)["host_id"] for row in r.stdout.splitlines()} == {
        "one",
        "two",
    }
