"""Opt-in acceptance test. No socket mounts or discovery of unrelated workloads."""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml
from fastapi.testclient import TestClient

from infradna import connect
from infradna.api import api
from infradna.listeners import OWNER_CHECK
from infradna.output import render
from infradna.scan import collect
from infradna.store import Profile, compare, get, profiles, register, save
from infradna.transport import AuthenticationError, execute


def command(*args):
    return subprocess.check_output(list(map(str, args)), text=True, timeout=60).strip()


def docker(*args):
    return command("docker", "--context", os.environ["INFRADNA_TEST_CONTEXT"], *args)


def exercise(tmp, cid):
    key = tmp / "lab key.pem"
    command(
        "ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "", "-f", key
    )
    docker("cp", str(key) + ".pub", cid + ":/home/inventory/.ssh/authorized_keys")
    docker("exec", cid, "chmod", "644", "/home/inventory/.ssh/authorized_keys")
    hostkey = docker("exec", cid, "cat", "/run/lab_host.pub")
    port = int(docker("port", cid, "22/tcp").split(":")[-1])
    known = tmp / "known_hosts"
    os.environ["INFRADNA_KNOWN_HOSTS"] = str(known)
    os.environ["INFRADNA_HOME"] = str(tmp)
    profile = Profile(
        id="lab", host="127.0.0.1", port=port, user="inventory", key=str(key)
    )
    for bad in ["", Path(str(key) + ".pub").read_text()]:
        known.write_text(f"[127.0.0.1]:{port} {bad}\n")
        try:
            collect(profile, ["system"])
        except AuthenticationError:
            continue
        raise AssertionError("SSH accepted an unknown or changed host key")
    print("Unknown and changed SSH host keys rejected.")
    known.write_text("")
    public = tmp / "host.pub"
    public.write_text(hostkey)
    fingerprint = command("ssh-keygen", "-lf", public).split()[1]
    from unittest.mock import patch

    with (
        TestClient(api, base_url="http://127.0.0.1:9090") as client,
        patch.object(connect, "choose_path", return_value=str(key)),
    ):
        client.headers.update(
            {"Origin": "http://127.0.0.1:9090", "X-InfraDNA-Token": api.state.token}
        )
        choice = client.post("/api/v1/key-selection", json={}).json()
        data = dict(
            id="first",
            host="127.0.0.1",
            port=port,
            user="inventory",
            selection=choice["selection"],
            fingerprint=fingerprint,
        )
        rejected = client.post(
            "/api/v1/connections", json={**data, "fingerprint": "SHA256:" + "A" * 43}
        )
        assert rejected.status_code == 400 and "mismatch" in rejected.text, (
            rejected.text
        )
        assert "first" not in profiles()
        with patch.object(
            connect.ec2,
            "fingerprint",
            side_effect=AssertionError("Unexpected AWS access"),
        ):
            preview = client.post(
                "/api/v1/connections",
                json={**data, "preview_unknown": True, "fingerprint": None},
            )
            assert preview.json()["fingerprint"] == fingerprint
            assert "first" not in profiles()
            response = client.post(
                "/api/v1/connections",
                json={**data, "fingerprint": preview.json()["fingerprint"]},
            )
            assert response.json().get("verified_by") == "manual fingerprint", (
                response.text
            )
        assert response.status_code == 200, response.text
        assert "lab key" not in client.get("/api/v1/hosts").text
        assert (
            collect(profiles()["first"], ["system"]).collector_status["system"]
            == "success"
        )
        unused = tmp / "not-authorized.pem"
        command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", unused)
        with patch.object(connect, "choose_path", return_value=str(unused)):
            other = client.post("/api/v1/key-selection", json={}).json()
        rejected = client.post(
            "/api/v1/connections",
            json={
                **data,
                "id": "wrong-key",
                "selection": other["selection"],
                "fingerprint": None,
                "preview_unknown": True,
            },
        )
        assert rejected.status_code == 400 and "can read the key" in rejected.text, (
            rejected.text
        )
        assert "wrong-key" not in profiles()
        print(
            "AWS-free verification and readable but unauthorized PEM diagnosis passed."
        )
    print(
        "PEM selection, host fingerprint verification and pinned reconnection passed."
    )
    # Only the disposable lab has this fixture and loopback-only test listener.
    config = tmp / "nginx.conf"
    config.write_text(
        "events {}\nhttp { include /etc/nginx/sites-enabled/*; }\n"
        "# include /etc/nginx/conf.d/*.conf;\n",
        newline="\n",
    )
    docker("cp", config, cid + ":/etc/nginx/nginx.conf")
    docker("exec", cid, "mkdir", "-p", "/etc/nginx/conf.d")
    config.write_text("server { location / { proxy_pass http://skipped.invalid; } }")
    docker("cp", config, cid + ":/etc/nginx/conf.d/disabled.conf")
    config.write_text(
        "server { listen 8080; server_name routes.example; include conf.d/active.conf; }",
    )
    docker("cp", config, cid + ":/etc/nginx/sites-enabled/extra")
    config.write_text(
        'location = /health { return 200 "DO_NOT_SAVE"; }\n'
        "location /app { proxy_pass http://backend/private?api_key=DO_NOT_SAVE; }\n"
        "location @fallback { fastcgi_pass unix:/run/php/php-fpm.sock; }\n",
        newline="\n",
    )
    docker("cp", config, cid + ":/etc/nginx/conf.d/active.conf")
    docker(
        "exec",
        "-d",
        "-u",
        "inventory",
        cid,
        "/opt/lab/bin/python",
        "-c",
        "import socket,time; s=socket.socket(); s.bind(('127.0.0.1',8000)); s.listen(); time.sleep(180)",
    )
    known.write_text(f"[127.0.0.1]:{port} {hostkey}\n")
    remote = collect(profile, ["system", "resources", "network", "nginx", "services"])
    print("SSH", remote.collector_status)
    assert (
        remote.collector_status["system"]
        == remote.collector_status["resources"]
        == "success"
    )
    assert any(
        a.type == "socket" and a.attributes["port"] == 22
        for a in remote.assets.values()
    )
    assert any(e.kind == "balances" for e in remote.relationships)
    assert any(e.kind == "forwards" for e in remote.relationships)
    assert remote.collector_status["nginx"] == "success"
    assert {
        a.attributes["location"] for a in remote.assets.values() if a.type == "proxy"
    } == {"/api", "exact /health", "/app", "@fallback"}
    assert any(a.name == "unix:/run/php/php-fpm.sock" for a in remote.assets.values())
    assert "skipped.invalid" not in remote.model_dump_json()
    assert any(
        e.kind == "matches"
        and e.confidence == "inferred"
        and remote.assets[e.source_id].name == "127.0.0.1:8000"
        and remote.assets[e.target_id].type == "socket"
        and remote.assets[e.target_id].attributes["processes"]
        for e in remote.relationships
    )
    print("Nginx group matched the lab listener. Disabled site excluded.")

    # The lab contains no sudo policy. Supply only the fixed ss result using
    # the test container's own root account, without changing any permissions.
    def lab_owner_runner(target, args, timeout):
        if tuple(args) == OWNER_CHECK:
            return docker("exec", "-u", "0", cid, "/usr/bin/ss", "-H", "-lntup")
        return execute(target, args, timeout)

    owners = collect(
        profile, ["network"], runner=lab_owner_runner, privileged_owners=True
    )
    ssh_sockets = [
        a.attributes
        for a in owners.assets.values()
        if a.type == "socket" and a.attributes["port"] == 22
    ]
    assert ssh_sockets and all("sshd" in d["processes"] for d in ssh_sockets)
    print(
        "Verified privileged ss evidence for the disposable SSH listener using the lab-only runner."
    )
    assert "DO_NOT_SAVE" not in remote.model_dump_json()
    assert remote.collector_status["services"] != "success"
    save(remote)
    assert get(remote.snapshot_id) == remote

    register(profile)
    with TestClient(api, base_url="http://127.0.0.1:9090") as c:
        headers = {
            "Origin": "http://127.0.0.1:9090",
            "X-InfraDNA-Token": api.state.token,
        }
        c.headers.update(headers)
        start = c.post(
            "/api/v1/scans",
            json={"profile": "lab", "collectors": ["system", "resources", "nginx"]},
            headers=headers,
        )
        assert start.status_code == 202
        for _ in range(300):
            result = c.get("/api/v1/scans/" + start.json()["id"]).json()
            if result["status"] not in {"running", "queued"}:
                break
            time.sleep(0.2)
        assert result["status"] == "completed", result
        for fmt in ("markdown", "json", "mermaid"):
            res = c.get(
                "/api/v1/snapshots/" + result["snapshot_id"] + "/export?format=" + fmt
            )
            assert res.status_code == 200 and "DO_NOT_SAVE" not in res.text
        assert (
            c.get(
                "/api/v1/diff?from="
                + remote.snapshot_id
                + "&to="
                + result["snapshot_id"]
            ).status_code
            == 200
        )
        # Exercise the real scheduler against the disposable SSH fixture only.
        plan = c.post(
            "/api/v1/schedules",
            json={
                "profile": "lab",
                "minutes": 60,
                "first_run": int(time.time()) + 3,
                "collectors": ["system", "resources", "nginx"],
            },
        )
        assert plan.status_code == 200
        for _ in range(120):
            latest = c.get("/api/v1/fleet").json()["latest"]["lab"]
            if latest["scheduled"]:
                break
            time.sleep(0.5)
        assert latest["scheduled"] and latest["snapshot"]
        assert latest["baseline"] == result["snapshot_id"]
        assert c.post("/api/v1/schedules/lab/remove", json={}).status_code == 200
    print("API, SSH, scheduled snapshots, comparison and downloads passed.")
    wheel = max(Path("dist").glob("*.whl"), key=lambda f: f.stat().st_mtime_ns)
    docker("cp", wheel, cid + ":/tmp/" + wheel.name)
    docker(
        "exec", cid, "/opt/lab/bin/pip", "install", "--no-deps", "/tmp/" + wheel.name
    )
    local = docker(
        "exec",
        "-u",
        "inventory",
        cid,
        "/opt/lab/bin/infradna",
        "scan",
        "--local",
        "--collectors",
        "system,resources,nginx",
        "--json",
    )
    assert "Ubuntu 24.04" in local and "DO_NOT_SAVE" not in local
    assert json.loads(local)["host_id"] == "local"
    print("Ubuntu wheel and local scan passed.")
    config.write_text("server { server_name outside.invalid; }")
    docker("cp", config, cid + ":/tmp/blocked.conf")
    docker(
        "exec", cid, "ln", "-s", "/tmp/blocked.conf", "/etc/nginx/sites-enabled/outside"
    )
    partial = collect(profile, ["nginx"])
    assert partial.collector_status["nginx"] == "partial"
    assert "outside.invalid" not in partial.model_dump_json()
    assert sum(a.type == "proxy" for a in partial.assets.values()) == 4
    print("Nested Nginx routes preserved after blocking an out-of-tree symlink.")

    def restricted(_, args, timeout):
        assert args[:3] == ["docker", "--host", "unix:///var/run/docker.sock"]
        sub = args[3:]
        if sub[0] == "ps":
            return docker(*sub, "--filter", "id=" + cid)
        if sub[1] == "ls":
            if sub[0] == "image":
                return docker(*sub, "--filter", "reference=infradna-lab:local")
            if sub[0] == "volume":
                volume = docker(
                    "inspect", "--format", "{{(index .Mounts 0).Name}}", cid
                )
                assert len(volume) == 64
                return docker(*sub, "--filter", "name=" + volume)
            assert sub[0] == "network"
            return docker(*sub, "--filter", "name=" + network)
        assert sub[1:3] == ["inspect", "--format"] and len(sub) == 5
        if sub[0] == "container":
            assert sub[4] == cid
        else:
            assert sub[0] == "image" and sub[4] == docker(
                "inspect", "--format", "{{.Image}}", cid
            )
        return docker(*sub)

    before = collect(None, ["docker"], runner=restricted)
    print("Scoped Docker", before.collector_status)
    assert before.collector_status["docker"] == "success"
    assert "DO_NOT_SAVE" not in before.model_dump_json()
    draft = render(before, "compose")
    service = next(iter(yaml.safe_load(draft)["services"].values()))
    assert service["environment"]["TEST_PASSWORD"].startswith("$" + "{")
    assert service["ports"] == [f"127.0.0.1:{port}:22/tcp"]
    assert service["volumes"][0]["target"] == "/test-volume"
    path = tmp / "compose.yml"
    path.write_text(draft)
    docker("compose", "-f", path, "config", "--no-interpolate", "--quiet")
    docker("update", "--restart", "on-failure:2", cid)
    after = collect(None, ["docker"], runner=restricted)
    assert {"restart", "restart_retries"} <= {
        c["field_path"] for c in compare(before, after)
    }
    assert "on-failure:2" in render(after, "compose")
    print("Compose validation and live restart-policy drift passed.")
    docker("stop", "--time", "2", cid)
    stopped = collect(None, ["docker"], runner=restricted)
    assert stopped.collector_status["docker"] == "success"
    assert any(e.kind == "configured-port" for e in stopped.relationships)
    assert not any(e.kind == "publishes" for e in stopped.relationships)
    assert not yaml.safe_load(render(stopped, "compose"))["services"]
    print("Stopped lab workload kept in inventory and excluded from Compose.")


if __name__ == "__main__":
    if sys.argv[1:] != ["--authorized-test-daemon"]:
        sys.exit("Explicit test daemon authorization required.")
    with tempfile.TemporaryDirectory() as folder:
        network = "infradna-" + Path(folder).name
        network_id = docker("network", "create", network)
        try:
            cid = docker(
                "run",
                "-d",
                "--network",
                network,
                "-p",
                "127.0.0.1::22",
                "--env",
                "TEST_PASSWORD=DO_NOT_SAVE",
                "-v",
                "/test-volume",
                "infradna-lab:local",
            )
            try:
                time.sleep(1)
                exercise(Path(folder), cid)
            finally:
                docker("rm", "-f", "-v", cid)
        finally:
            docker("network", "rm", network_id)
