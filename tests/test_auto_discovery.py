"""Synthetic tests exercise the same bounded reader used by SSH scans."""

import json
import os

import pytest

from infradna import nginx_reader
from infradna.jobs import ScanRequest
from infradna.listeners import OWNER_CHECK
from infradna.scan import DEFAULTS, collect
from infradna.store import Snapshot
from infradna.transport import AuthenticationError, Cancelled, Unavailable


@pytest.fixture(autouse=True)
def linux_reader_flags(monkeypatch):
    # Windows synthetic files only. The SSH lab exercises the actual Linux open flags.
    if os.name == "nt":
        monkeypatch.setattr(os, "O_NOFOLLOW", 0, raising=False)
        monkeypatch.setattr(os, "O_NONBLOCK", 0, raising=False)


def nginx(root):
    events = []
    nginx_reader.probe(root, events.append)
    text = "nginx-events-v1\n" + "\n".join(map(json.dumps, events))
    assert "CANARY" not in text
    result = collect(None, ["nginx"], runner=lambda *_: text)
    assert "CANARY" not in result.model_dump_json()
    assert Snapshot.model_validate_json(result.model_dump_json()) == result
    return result


def test_nested_locations_and_context(tmp_path):
    (tmp_path / "nginx.conf").write_text("""
      # include disabled.conf;
      http { include sites/*.conf; }
      stream { upstream backend { server 127.0.0.1:9000; }
        server { listen 9001; proxy_pass backend; } }
      """)
    (tmp_path / "sites").mkdir()
    (tmp_path / "disabled.conf").write_text("server { server_name CANARY; }")
    (tmp_path / "sites" / "app.conf").write_text(r"""
      upstream backend { server 127.0.0.1:8000 weight=3; }
      server {
        listen 443 ssl;
        server_name test.example;
        location /api { include snippets/route.conf; }
        location = /health { return 200 'CANARY'; }
        location @fallback { proxy_pass https://other.example; }
        location ~* "\.php$" { fastcgi_pass unix:/run/php/php.sock; }
        location /files { alias /CANARY; }
      }
      server { listen 80; server_name test.example; return 301 https://CANARY$request_uri; }
    """)
    (tmp_path / "snippets").mkdir()
    (tmp_path / "snippets" / "route.conf").write_text("""
      proxy_set_header Authorization CANARY;
      proxy_pass "http://backend/path?CANARY=1";
    """)
    s = nginx(tmp_path)
    assert s.collector_status["nginx"] == "success"
    routes = [a.attributes for a in s.assets.values() if a.type == "proxy"]
    assert len(routes) == 7
    assert any(
        d["location"] == "exact /health" and d["directives"] == ["return"]
        for d in routes
    )
    assert any(d["location"] == r"~* \.php$" for d in routes)
    assert any(d["listen"] == ["80"] and d["location"] == "/" for d in routes)
    groups = {
        s.assets[e.source_id].name: s.assets[e.target_id].name
        for e in s.relationships
        if e.kind == "balances"
    }
    assert groups == {
        "backend": "127.0.0.1:8000",
        "stream/backend": "stream/127.0.0.1:9000",
    }
    targets = {
        s.assets[e.target_id].name for e in s.relationships if e.kind == "forwards"
    }
    assert targets == {
        "backend",
        "stream/backend",
        "other.example:443",
        "unix:/run/php/php.sock",
    }


def test_includes_cannot_escape_or_read_key_material(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside").write_text("server { server_name CANARY; }")
    (root / "tls.pem").write_text("server { server_name CANARY; }")
    (root / "nginx.conf").write_text("""
      include ../outside;
      include missing.conf;
      include tls.pem;
      include nginx.conf;
      server { server_name example.test;
          location /payment { proxy_pass http://user:CANARY@backend; }
          location /dynamic { proxy_pass http://$dynamic_backend; }
          location /ok { grpc_pass grpc://127.0.0.1:7000; } }
    """)
    s = nginx(root)
    assert s.collector_status["nginx"] == "partial"
    assert sum(a.attributes.get("unresolved", False) for a in s.assets.values()) == 2
    assert [a.name for a in s.assets.values() if a.type == "upstream"] == [
        "127.0.0.1:7000"
    ]
    assert len(s.findings) >= 3


def test_bounded_reader(tmp_path, monkeypatch):
    monkeypatch.setattr(nginx_reader, "MAX_BYTES", 24)
    (tmp_path / "nginx.conf").write_text("server { server_name CANARY; }")
    s = nginx(tmp_path)
    assert s.collector_status["nginx"] == "partial"
    assert any("limit" in f.summary for f in s.findings)


def test_no_nginx_automatic_detection():
    assert "nginx" in DEFAULTS and "docker" not in DEFAULTS
    s = collect(None, ["nginx"], runner=lambda *_: 'nginx-events-v1\n["absent"]')
    assert s.collector_status == {"nginx": "success"} and not s.assets
    assert any("No Nginx" in f.summary for f in s.findings)


def listeners(extra=None, *, privileged=False, lsof=None):
    calls = []

    def run(_, args, timeout):
        calls.append(tuple(args))
        if args[0] == "ip":
            return "[]"
        if args[0] == "systemctl":
            return "demo.service loaded active running Demo"
        if args[0] == "ss":
            return (
                "tcp LISTEN 0 16 0.0.0.0:8443 *:* ino:76543 cgroup:/system.slice/demo.service\n"
                'udp UNCONN 0 0 0.0.0.0:8443 *:* users:(("dns",pid=5423,fd=4)) ino:7777'
            )
        if args[0] == "lsof":
            if lsof is None:
                raise Unavailable
            return lsof
        assert tuple(args) == OWNER_CHECK
        if isinstance(extra, Exception):
            raise extra
        return extra

    s = collect(None, ["network", "services"], runner=run, privileged_owners=privileged)
    assert "76543" not in s.model_dump_json() and "5423" not in s.model_dump_json()
    tcp = next(a.attributes for a in s.assets.values() if a.name.startswith("tcp "))
    return s, tcp, calls


def test_inode_owner_and_cgroup():
    s, tcp, calls = listeners(
        privileged=True,
        lsof="p8\ncother\nf3\nPUDP\ni76543\np9\ncweb\nf4\ni76543\nPTCP\n",
    )
    assert tcp["processes"] == ["web"] and tcp["owner_sources"] == ["lsof"]
    assert tcp["service_units"] == ["demo.service"]
    assert any(e.kind == "socket-group" for e in s.relationships)
    assert s.collector_status["network"] == "success" and OWNER_CHECK not in calls


def test_no_silent_elevation_or_guessing():
    s, tcp, calls = listeners()
    assert s.collector_status["network"] == "partial" and not tcp["processes"]
    assert tcp["service_units"] == ["demo.service"] and OWNER_CHECK not in calls
    assert not ScanRequest(profile="test").privileged_owners
    for fields in ({"profile": "local"}, {"profile": "test", "collectors": ["nginx"]}):
        with pytest.raises(ValueError):
            ScanRequest(**fields, privileged_owners=True)


def test_explicit_fixed_owner_check():
    s, tcp, calls = listeners(
        'tcp LISTEN 0 16 0.0.0.0:8443 *:* users:(("web",pid=2,fd=4))\n'
        'tcp LISTEN 0 16 127.0.0.1:8443 *:* users:(("other",pid=4,fd=6))',
        privileged=True,
    )
    assert calls.count(("/usr/bin/sudo", "-n", "/usr/bin/ss", "-H", "-lntup")) == 1
    assert tcp["processes"] == ["web"] and tcp["owner_sources"] == ["sudo ss"]
    assert s.collector_status["network"] == "success"


@pytest.mark.parametrize(
    "failure", [Unavailable(), PermissionError(), RuntimeError(), TimeoutError()]
)
def test_no_sudo_retry(failure):
    s, tcp, calls = listeners(failure, privileged=True)
    assert calls.count(OWNER_CHECK) == 1 and not tcp["processes"]
    assert s.collector_status["network"] == "partial"
    assert any("did not request a password" in f.summary for f in s.findings)


@pytest.mark.parametrize("failure", [Cancelled(), AuthenticationError()])
def test_auth_and_cancel_abort(failure):
    with pytest.raises(type(failure)):
        listeners(failure, privileged=True)
