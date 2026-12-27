"""Evidence and recovery regressions. Real inventories stay outside the repository."""

import os
import sqlite3
import subprocess
from contextlib import closing, nullcontext
from pathlib import Path

import pytest
import yaml
from test_inventory import sample

from infradna import store
from infradna.output import render
from infradna.scan import collect
from infradna.topology import application_edges, application_ids, enrich, running


def assets(s, kind):
    return [a for a in s.assets.values() if a.type == kind]


@pytest.mark.parametrize("state", ["paused", "exited", "created", "dead", "restarting"])
def test_inactive_docker_state(state):
    # Stale NetworkSettings can still contain mappings on a paused container.
    s = sample(state=state)
    d = assets(s, "container")[0].attributes
    assert not d["ports"] and d["configured_ports"] == ["127.0.0.1:8080:80/tcp"]
    assert not any(e.kind == "publishes" for e in s.relationships)
    assert any(
        e.kind == "configured-port" and e.confidence == "configured"
        for e in s.relationships
    )
    assert not yaml.safe_load(render(s, "compose"))["services"]
    assert "container: web" not in render(s, "mermaid")
    assert f"web ({state})" in render(s, "mermaid-full")


def test_unverified_bind_is_not_published():
    s = sample(published=False)
    assert s.collector_status["docker"] == "partial"
    draft = render(s, "compose")
    assert "unverified port settings" in draft
    assert "ports" not in yaml.safe_load(draft)["services"]["web"]


def test_binding_conflicts_and_address_families():
    s = sample()
    web = assets(s, "container")[0]
    web.attributes["ports"] += [":::8080:80/tcp", "127.0.0.1:8080:53/udp"]
    other = web.model_copy(deep=True)
    other.name = "other"
    other.attributes["ports"] = ["0.0.0.0:8080:443/tcp"]
    s.assets["local:container:other"] = other
    draft = render(enrich(s), "compose")
    services = yaml.safe_load(draft)["services"]
    assert "Conflicting IPv4 bindings" in draft
    assert set(services["web"]["ports"]) == {
        "[::]:8080:80/tcp",
        "127.0.0.1:8080:53/udp",
    }
    assert "ports" not in services["other"]
    other.attributes["state"] = "exited"
    draft = render(enrich(s), "compose")
    services = yaml.safe_load(draft)["services"]
    assert "Conflicting" not in draft
    assert set(services) == {"web"} and len(services["web"]["ports"]) == 3


def test_proxy_route_uses_local_tcp_evidence_only():
    def run(_, args, timeout):
        if args[0] == "ip":
            return "[]"
        if args[0] == "ss":
            return "\n".join(
                [
                    'tcp LISTEN 0 64 0.0.0.0:80 *:* users:(("app",pid=1,fd=2))',
                    'tcp LISTEN 0 64 0.0.0.0:80 *:* users:(("worker",pid=2,fd=3))',
                    "udp UNCONN 0 64 0.0.0.0:80 *:*",
                    "tcp LISTEN 0 64 192.0.2.10:443 *:*",
                ]
            )
        return "site\nblock\nserver_name test.example\nhttp_pass localhost\nhttp_pass 192.0.2.2:80\nhttps_pass localhost\nend\nrestricted\ninclude_skipped\nunsupported"

    s = collect(None, ["network", "nginx"], runner=run)
    assert s.collector_status == {"network": "partial", "nginx": "partial"}
    inferred = [e for e in s.relationships if e.confidence == "inferred"]
    assert len(inferred) == 1
    assert s.assets[inferred[0].source_id].name == "localhost:80"
    assert s.assets[inferred[0].target_id].attributes["processes"] == ["app", "worker"]
    summaries = " ".join(f.summary for f in s.findings)
    for phrase in [
        "2 of 3 listeners",
        "unreadable",
        "includes were skipped",
        "unsupported proxy_pass",
        "lack a matching TCP",
    ]:
        assert phrase in summaries


def test_network_retries_without_process_info():
    def run(_, args, timeout):
        if args[0] == "ip":
            return "[]"
        if args[-1] in ("--cgroup", "-lntup"):
            raise PermissionError
        assert args == ["ss", "-H", "-lntu"]
        return "tcp LISTEN 0 64 [::]:8080 [::]:*"

    s = collect(None, ["network"], runner=run)
    assert s.collector_status["network"] == "partial"
    assert assets(s, "socket")[0].attributes["processes"] == []
    assert any("1 of 1 listeners" in f.summary for f in s.findings)


def test_legacy_snapshot_does_not_reactivate_stopped_binding():
    s = sample(proxy=True, port=8000)
    web = assets(s, "container")[0]
    web.attributes["state"] = "exited"
    enrich(s)
    assert not web.attributes["ports"]
    assert web.attributes["configured_ports"]
    assert not any(s.assets[e.source_id].type == "binding" for e in s.relationships)
    assert "socket: tcp" in render(s, "mermaid")
    assert "configured-port" in render(s, "mermaid-full")
    assert enrich(s.model_copy(deep=True)) == s


def test_mixed_workload_recovery():
    """Use invented workloads for reproducible public regression checks."""
    s = sample(proxy=True)
    web = assets(s, "container")[0]
    web.attributes.update(
        digest="example/web@sha256:" + "b" * 64,
        networks=["bridge"],
        ports=["127.0.0.1:8080:80/tcp", "::1:8080:80/tcp"],
    )
    inactive = web.model_copy(deep=True)
    inactive.name = "archived"
    inactive.attributes["state"] = "exited"
    s.assets["local:container:archived"] = inactive
    s = enrich(s)
    assert enrich(s.model_copy(deep=True)) == s
    assert render(s, "mermaid").count('["container: ') == 1
    assert render(s, "mermaid-full").count('["container: ') == 2
    paths = [
        edge
        for edge in application_edges(s, application_ids(s))
        if edge.kind == "matches" and s.assets[edge.source_id].type == "upstream"
    ]
    assert len(paths) == 1 and paths[0].confidence == "inferred"
    assert s.assets[paths[0].target_id].attributes["processes"] == ["api"]
    draft = render(s, "compose")
    doc = yaml.safe_load(draft)
    assert set(doc["services"]) == {"web"}
    service = doc["services"]["web"]
    assert service["image"] == web.attributes["digest"]
    assert service["network_mode"] == "bridge"
    assert set(service["ports"]) == {"127.0.0.1:8080:80/tcp", "[::1]:8080:80/tcp"}
    assert service["environment"]["DATABASE_URL"].startswith("${INFRA_")
    assert doc["volumes"][service["volumes"][0]["source"]]["external"]
    assert "Skipped 1" in draft
    assert "without a matching Docker publication" in draft


@pytest.mark.skipif(
    not (os.getenv("INFRADNA_REGRESSION_FILE") or os.getenv("INFRADNA_REGRESSION_ID")),
    reason="Private snapshot not provided",
)
def test_private_inventory_regression(monkeypatch):
    # Never persist the recording, export its values to stdout, or deploy the draft.
    if path := os.getenv("INFRADNA_REGRESSION_FILE"):
        raw = Path(path).read_bytes()
    else:
        archive = (
            Path(os.getenv("INFRADNA_HOME", Path.home() / ".infradna")) / "inventory.db"
        )
        with closing(
            sqlite3.connect(archive.resolve().as_uri() + "?mode=ro", uri=True)
        ) as source:
            row = source.execute(
                "SELECT data FROM snapshots WHERE id=?",
                (os.environ["INFRADNA_REGRESSION_ID"],),
            ).fetchone()
            assert row is not None, "Missing private snapshot"
            raw = row[0]
    original = store.Snapshot.model_validate_json(raw)
    db = sqlite3.connect(":memory:")
    try:
        db.execute("CREATE TABLE snapshots(id TEXT PRIMARY KEY,host TEXT,data TEXT)")
        monkeypatch.setattr(store, "database", lambda: nullcontext(db))
        store.save(original)
        s = store.get(original.snapshot_id)
        assert (
            db.execute("SELECT data FROM snapshots").fetchone()[0]
            == original.model_dump_json()
        )
    finally:
        db.close()
    assert enrich(s.model_copy(deep=True)) == s
    # Check archive-specific behavior without publishing a real host's inventory.
    ids = application_ids(s)
    for edge in application_edges(s, ids):
        assert edge.source_id in ids and edge.target_id in ids
    for edge in s.relationships:
        if edge.kind == "publishes":
            assert running(s.assets[edge.source_id])
        if edge.kind == "matches" and s.assets[edge.source_id].type == "upstream":
            assert edge.confidence == "inferred"
    containers = assets(s, "container")
    active = [a for a in containers if running(a)]
    assert render(s, "mermaid").count('["container: ') == len(active)
    assert render(s, "mermaid-full").count('["container: ') == len(containers)
    draft = render(s, "compose")
    doc = yaml.safe_load(draft)
    assert set(doc["services"]) <= {a.name for a in active}
    for service in doc["services"].values():
        assert all(
            value.startswith("${INFRA_") and ":?" in value
            for value in service.get("environment", {}).values()
        )
    assert all(volume["external"] for volume in doc["volumes"].values())
    if os.getenv("INFRADNA_CHECK_COMPOSE") == "1":
        result = subprocess.run(
            ["docker", "compose", "-f", "-", "config", "--no-interpolate", "--quiet"],
            input=draft.encode(),
            capture_output=True,
            timeout=20,
        )
        assert result.returncode == 0
