import json
import subprocess

import pytest
import yaml
from fastapi.testclient import TestClient

from infradna.api import api
from infradna.output import render
from infradna.scan import AuthenticationError, collect, execute
from infradna.store import Profile, compare, get, save


def sample(version="v1", port=8080, *, state="running", published=True, proxy=False):
    def run(_, args, timeout):
        if "ls" in args:
            if "network" in args:
                return "frontend\tbridge"
            if "volume" in args:
                return "data\tlocal"
            return "sha256:" + "a" * 64 + "\texample/web\t" + version
        if "ps" in args:
            return "a" * 64
        if "image" in args:
            return json.dumps("sha256:" + "a" * 64) + "\t[]"
        if "inspect" in args:
            configured = {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}
            props = [
                "/web",
                "example/web:" + version,
                "always",
                0,
                configured if published else {},
                "shop",
                "frontend",
                "1",
                "sha256:" + "a" * 64,
                state,
                configured,
            ]
            return (
                "\t".join(map(json.dumps, props))
                + '\t"DATABASE_URL" \t"frontend" \t"volume" "data" "/data" true END'
            )
        if args[0] == "ip":
            return '[{"ifname":"eth0","addr_info":[],"secret":"CANARY"}]'
        if args[0] == "ss":
            if proxy:
                return f'tcp LISTEN 0 128 127.0.0.1:{port} *:*\ntcp LISTEN 0 128 *:8000 *:* users:(("api",pid=24,fd=4))'
            return 'tcp LISTEN 0 128 *:80 *:* users:(("web",pid=24,fd=4))'
        if args[0] == "sh":
            return "site\nblock\nserver_name shop.example\nlocation /api\nhttp_pass localhost:8000\nend\nend"
        if args[0] == "hostname":
            return "staging"
        if args[0] == "uname":
            return "6"
        return 'PRETTY_NAME="Ubuntu"\nTOKEN=CANARY'

    selected = ["system", "network", "docker"]
    if proxy:
        selected.append("nginx")
    return collect(None, selected, runner=run)


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("INFRADNA_HOME", str(tmp_path))


def test_roundtrip():
    s = sample()
    assert set(s.collector_status.values()) == {"success"}
    save(s)
    assert get(s.snapshot_id) == s
    for fmt in ["json", "markdown", "mermaid", "compose"]:
        assert "CANARY" not in render(s, fmt)
    service = yaml.safe_load(render(s, "compose"))["services"]["web"]
    assert service["ports"] == ["127.0.0.1:8080:80/tcp"]
    assert service["volumes"][0]["source"] == "data"
    assert not compare(s, sample())
    assert {"image", "ports"} <= {d["field_path"] for d in compare(s, sample("v2", 81))}


@pytest.mark.parametrize("exc", [PermissionError, TimeoutError, FileNotFoundError])
def test_missing(exc):
    def fail(*args):
        raise exc

    s = collect(None, ["docker"], runner=fail)
    assert {d["operation"] for d in compare(sample(), s)} == {"unknown"}


def test_api():
    s = sample()
    save(s)
    with TestClient(api, base_url="http://127.0.0.1") as c:
        assert c.get("/").status_code == 200
        assert c.get("/app.js").status_code == 200
        path = "/api/v1/snapshots/" + s.snapshot_id
        assert c.get(path).status_code == 403
        c.headers.update({"X-InfraDNA-Token": api.state.token})
        assert c.get(path).json()["assets"]
        assert c.get(path + "/graph").json()["edges"]
        assert c.get(path + "/export").json()["host_id"] == "local"
        assert c.get(path, headers={"Origin": "http://evil.test"}).status_code == 403
        assert c.post("/api/v1/scans", json={"command": "x"}).status_code >= 400
        assert c.get(path + "x").status_code == 404


def test_host_key(monkeypatch):
    import io

    class Fake:
        def __init__(self, args, **kw):
            assert "StrictHostKeyChecking=yes" in args
            self.stdout = io.BytesIO()
            self.stderr = io.BytesIO(b"Host key verification failed.")
            self.returncode = 255

        def wait(self, timeout):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    monkeypatch.setattr(subprocess, "Popen", Fake)
    with pytest.raises(AuthenticationError):
        execute(Profile(id="demo", host="demo", user="ops"), ["hostname"], 1)
    with pytest.raises(ValueError):
        Profile(id="test", host="-oProxyCommand=x", user="ops")
