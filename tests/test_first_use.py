from types import SimpleNamespace

import pytest

from infradna import connect
from infradna.store import profiles
from infradna.transport import AuthenticationError


@pytest.fixture
def form(tmp_path, monkeypatch):
    monkeypatch.setenv("INFRADNA_HOME", str(tmp_path))
    monkeypatch.setattr(connect, "has_trust_record", lambda _: False)
    monkeypatch.setattr(
        connect.ec2, "fingerprint", lambda *_: pytest.fail("Unexpected AWS lookup")
    )
    monkeypatch.setattr(connect, "execute", lambda *_: pytest.fail("Unexpected login"))
    monkeypatch.setattr(
        connect,
        "server_identity",
        lambda _: SimpleNamespace(
            fingerprint="SHA256:" + "A" * 43,
            get_name=lambda: "ssh-ed25519",
            get_base64=lambda: "B" * 68,
        ),
    )
    return connect.Connection(
        id="demo", host="sample.test", user="ubuntu", preview_unknown=True
    )


def test_login_only_after_review(form, monkeypatch):
    result = connect.connect(form)
    assert result["confirmation_required"] and not profiles()
    form.fingerprint = "SHA256:" + "C" * 43
    with pytest.raises(connect.SetupError, match="mismatch"):
        connect.connect(form)
    assert not profiles()
    logged_in = []
    monkeypatch.setattr(
        connect, "execute", lambda p, *_: logged_in.append(p.server_key)
    )
    form.fingerprint = result["fingerprint"]
    assert connect.connect(form)["verified_by"] == "manual fingerprint"
    form.fingerprint = None
    form.id = "other"
    assert connect.connect(form)["verified_by"] == "saved key"
    assert logged_in == ["ssh-ed25519 " + "B" * 68] * 2


def test_known_host_without_preview(form, monkeypatch):
    monkeypatch.setattr(connect, "has_trust_record", lambda _: True)
    monkeypatch.setattr(
        connect, "server_identity", lambda *_: pytest.fail("Unexpected preview")
    )
    monkeypatch.setattr(connect, "execute", lambda *_: "connected")
    assert connect.connect(form)["verified_by"] == "OpenSSH"


@pytest.mark.parametrize(
    "detail,expected",
    [
        (b"bad permissions", "permissions"),
        (b"incorrect passphrase", "ssh-add"),
        (b"invalid format", "private key"),
        (b"", "can read the key"),
    ],
)
def test_safe_key_error(form, monkeypatch, tmp_path, detail, expected):
    key = tmp_path / "CANARY.pem"
    key.touch()
    form.key = str(key)

    def run(args, **kwargs):
        assert (
            args[0] == "ssh-keygen" and kwargs["stdout"] == connect.subprocess.DEVNULL
        )
        return SimpleNamespace(returncode=int(bool(detail)), stderr=detail + b" CANARY")

    monkeypatch.setattr(connect.subprocess, "run", run)
    message = connect.login_diagnostic(form, AuthenticationError("CANARY"))
    assert expected in message and "CANARY" not in message
