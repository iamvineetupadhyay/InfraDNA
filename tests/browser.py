"""Headless UI verification with synthetic snapshots, ephemeral token and mock SSH."""

import os
import socket
import subprocess
import tempfile
import threading
import time

import uvicorn
from test_inventory import sample

from infradna import connect, jobs
from infradna.api import api
from infradna.scheduler import Schedule, configure
from infradna.store import Asset, Edge, Profile, register, save
from infradna.transport import Cancelled


def simulated(profile, collectors, timeout, total, *, cancel, progress):
    progress("system", "running")
    if cancel.wait(1.6):
        raise Cancelled
    s = sample("v3", 8082)
    s.host_id = profile.id
    relabel(s)
    for key, status in s.collector_status.items():
        progress(key, status)
    return s


def relabel(s):
    s.assets = {k.replace("local:", s.host_id + ":", 1): v for k, v in s.assets.items()}
    for edge in s.relationships:
        edge.source_id = edge.source_id.replace("local:", s.host_id + ":", 1)
        edge.target_id = edge.target_id.replace("local:", s.host_id + ":", 1)


if __name__ == "__main__":
    jobs.collect = simulated
    from types import SimpleNamespace

    connect.has_trust_record = lambda p: False
    connect.server_identity = lambda p: SimpleNamespace(
        fingerprint="SHA256:" + "A" * 43,
        get_name=lambda: "ssh-ed25519",
        get_base64=lambda: "a" * 68,
    )
    connect.execute = lambda *_: "fixture"
    with tempfile.TemporaryDirectory() as home, socket.socket() as sock:
        os.environ["INFRADNA_HOME"] = home
        from pathlib import Path

        fake = Path(home) / "fixture.pem"
        fake.touch()
        connect.choose_path = lambda: str(fake)
        for host in ("web-east", "worker-01", "cache-01"):
            register(Profile(id=host, host=host + ".example.org", user="ops"))
            if host != "cache-01":
                snapshot = sample()
                snapshot.host_id = host
                relabel(snapshot)
                save(snapshot)
        configure(Schedule(profile="web-east", minutes=60))
        configure(Schedule(profile="worker-01", minutes=1440))
        for v, port in [("v1", 8080), ("v2", 8081)]:
            s = sample(v, port, proxy=True)
            for name in ("retired-web", "old-api"):
                key = "local:container:" + name
                s.assets[key] = Asset(
                    type="container",
                    name=name,
                    collector="docker",
                    attributes={"state": "exited", "ports": ["127.0.0.1:8000:80/tcp"]},
                )
                s.relationships.append(
                    Edge(
                        source_id="local:host:host",
                        target_id=key,
                        kind="has",
                        collector="docker",
                        confidence="observed",
                        evidence="Docker inventory",
                    )
                )
            s.host_id = "demo"
            relabel(s)
            save(s)
        sock.bind(("127.0.0.1", 0))
        url = "http://127.0.0.1:" + str(sock.getsockname()[1]) + "/"
        server = uvicorn.Server(
            uvicorn.Config(api, log_level="warning", proxy_headers=False)
        )
        t = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        t.start()
        try:
            for _ in range(100):
                if server.started:
                    break
                time.sleep(0.05)
            subprocess.run(
                [
                    "node",
                    "dashboard/tour.mjs"
                    if os.environ.get("INFRADNA_RECORD") == "1"
                    else "dashboard/test.mjs",
                ],
                env=dict(os.environ, LAB_URL=url, LAB_TOKEN=api.state.token),
                check=True,
                timeout=85,
            )
        finally:
            server.should_exit = True
            t.join(5)
