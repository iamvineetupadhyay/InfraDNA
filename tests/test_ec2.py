import base64
import shutil
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from urllib.parse import parse_qs

import pytest

from infradna import connect, ec2
from infradna.store import profiles
from infradna.transport import HostVerificationError

HOST = "10.2.3.4"
INSTANCE = "i-0123456789abcdef0"
FP = "SHA256:" + "x" * 43
LOG = f"""Boot output PRIVATE_CANARY
ec2: -----BEGIN SSH HOST KEY FINGERPRINTS-----
ec2: 256 SHA256:{"r" * 43} no comment (ECDSA)
ec2: 256 {FP} no comment (ED25519)
ec2: -----END SSH HOST KEY FINGERPRINTS-----
"""


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("INFRADNA_HOME", str(tmp_path))


@pytest.mark.parametrize(
    "output", [LOG, base64.b64encode(LOG.encode()).decode(), LOG + LOG]
)
def test_unique_ed25519(output):
    assert ec2.console_fingerprint(output) == FP


@pytest.mark.parametrize(
    "output",
    [
        None,
        "",
        FP + " (ED25519)",
        LOG.replace("ED25519", "RSA"),
        LOG + LOG.replace(FP, "SHA256:" + "a" * 43),
        LOG.split("-----END")[0],
    ],
)
def test_missing_or_conflicting_log(output):
    with pytest.raises(ec2.LookupFailed):
        ec2.console_fingerprint(output)


@pytest.mark.parametrize(
    "bad",
    [
        [],
        [dict(Id=INSTANCE, Address="10.2.3.5")],
        [dict(Id=INSTANCE, Address=HOST)] * 2,
    ],
)
def test_no_unrelated_lookup(bad, monkeypatch):
    def query(op, *args):
        assert op == "describe-instances"
        return {"Matches": bad}

    monkeypatch.setattr(ec2, "_query", query)
    with pytest.raises(ec2.LookupFailed):
        ec2.fingerprint(HOST)


def test_existing_trust_is_never_overridden(monkeypatch):
    monkeypatch.setattr(connect, "has_trust_record", lambda p: True)
    monkeypatch.setattr(
        ec2, "fingerprint", lambda h: pytest.fail("Unexpected AWS access")
    )

    def fail(*args):
        raise HostVerificationError

    monkeypatch.setattr(connect, "execute", fail)
    with pytest.raises(connect.SetupError):
        connect.connect(
            connect.Connection(id="demo", host=HOST, user="ubuntu", auto_ec2=True)
        )
    assert not profiles()


def test_pin_persists_without_log_or_further_aws_access(monkeypatch, tmp_path):
    monkeypatch.setattr(connect, "has_trust_record", lambda p: False)

    def query(op, *args):
        if op == "describe-instances":
            assert "Name=private-ip-address,Values=" + HOST in args
            return {"Matches": [dict(Id=INSTANCE, Address=HOST)]}
        assert op == "get-console-output" and INSTANCE in args
        return {"Id": INSTANCE, "Log": LOG}

    monkeypatch.setattr(ec2, "_query", query)
    monkeypatch.setattr(
        connect,
        "verify_key",
        lambda p, fp: "ssh-ed25519 " + "x" * 68 if fp == FP else pytest.fail(),
    )
    monkeypatch.setattr(connect, "execute", lambda *args: "ok")
    form = connect.Connection(id="demo", host=HOST, user="ubuntu", auto_ec2=True)
    assert connect.connect(form)["verified_by"] == "AWS EC2"
    monkeypatch.setattr(ec2, "_query", lambda *_: pytest.fail("Should use pinned key"))
    form.update = True
    assert connect.connect(form)["verified_by"] == "saved key"
    assert b"PRIVATE_CANARY" not in (tmp_path / "inventory.db").read_bytes()


def test_permissions_failure_redacted(monkeypatch):
    monkeypatch.setattr(
        ec2.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(
            returncode=1, stderr=b"AccessDenied PRIVATE_CANARY"
        ),
    )
    with pytest.raises(ec2.LookupFailed, match="permissions") as exc:
        ec2.fingerprint(HOST)
    assert "PRIVATE_CANARY" not in str(exc.value)


@pytest.mark.skipif(not shutil.which("aws"), reason="AWS CLI v2 unavailable")
def test_real_cli_against_loopback_only(tmp_path, monkeypatch):
    # Route only this test to an unsigned local EC2 protocol fixture.
    operations = []

    class Fixture(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            data = parse_qs(
                self.rfile.read(int(self.headers["Content-Length"])).decode()
            )
            op = data["Action"][0]
            operations.append(op)
            if op == "DescribeInstances":
                xml = f"<reservationSet><item><instancesSet><item><instanceId>{INSTANCE}</instanceId><privateIpAddress>{HOST}</privateIpAddress></item></instancesSet></item></reservationSet>"
            else:
                xml = f"<instanceId>{INSTANCE}</instanceId><output>{base64.b64encode(LOG.encode()).decode()}</output>"
            body = f'<{op}Response xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">{xml}</{op}Response>'.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    run = ec2.subprocess.run
    with HTTPServer(("127.0.0.1", 0), Fixture) as server:
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        def local(args, **kw):
            kw["env"] = {k: v for k, v in kw["env"].items() if not k.startswith("AWS_")}
            kw["env"].update(
                AWS_EC2_METADATA_DISABLED="true",
                AWS_CONFIG_FILE=str(tmp_path / "empty"),
                AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / "empty"),
                NO_PROXY="127.0.0.1",
            )
            return run(
                [
                    *args,
                    "--region",
                    "us-east-1",
                    "--no-sign-request",
                    "--endpoint-url",
                    f"http://127.0.0.1:{server.server_port}",
                ],
                **kw,
            )

        monkeypatch.setattr(ec2.subprocess, "run", local)
        try:
            assert ec2.fingerprint(HOST) == FP
        finally:
            server.shutdown()
        assert operations == ["DescribeInstances", "GetConsoleOutput"]
