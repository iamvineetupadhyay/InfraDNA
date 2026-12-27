"""Interactive, controller-local SSH setup. Never accept a key path from HTTP."""

import logging
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from pydantic import Field

from . import ec2
from .store import Profile, profiles, register, replace_credentials
from .transport import (
    AgentError,
    AuthenticationError,
    HostVerificationError,
    KeyAccessError,
    NegotiationError,
    SignatureError,
    execute,
    lookup_name,
)


class SetupError(Exception):
    """Messages here must contain no server output or local paths."""


class Connection(Profile):
    auto_ec2: bool = False
    preview_unknown: bool = False
    selection: str | None = Field(default=None, pattern=r"^[a-f0-9]{32}$")
    fingerprint: str | None = Field(default=None, pattern=r"^SHA256:[a-zA-Z0-9+/]{43}$")
    update: bool = False


_picker = threading.Lock()
_lock = threading.Lock()
_choices = {}
_connecting = threading.BoundedSemaphore(2)
_log = logging.getLogger("infradna.host_verification")
_log.addHandler(logging.NullHandler())
_log.propagate = False


def choose_path():
    # Run the native dialog on its own main thread, separate from the web server.
    program = """
import tkinter as tk
from tkinter import filedialog
import sys
root=tk.Tk()
root.withdraw()
root.attributes("-topmost",True)
path=filedialog.askopenfilename(parent=root,title="InfraDNA - Select a local SSH private key",filetypes=[("EC2 private key","*.pem"),("SSH key","*")])
root.destroy()
sys.stdout.buffer.write(path.encode("utf8"))
"""
    try:
        return subprocess.check_output(
            [sys.executable, "-I", "-c", program],
            stderr=subprocess.DEVNULL,
            timeout=120,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).decode("utf8")
    except (OSError, subprocess.SubprocessError):
        raise SetupError(
            "The desktop key picker is unavailable or timed out. Use an SSH agent or register the key with the CLI."
        ) from None


def pick():
    if not _picker.acquire(blocking=False):
        raise SetupError("A key selection window is already open.")
    try:
        path = choose_path()
    finally:
        _picker.release()
    if not path:
        return {"selection": None}
    file = Path(path)
    if (
        not file.is_absolute()
        or path.startswith(("//", "\\\\"))
        or any(c in path for c in "\r\n%$")
        or not file.is_file()
        or file.suffix.lower() == ".pub"
    ):
        raise SetupError(
            "Select a local private key file, not a public key or network path."
        )
    handle = secrets.token_hex(16)
    with _lock:
        if len(_choices) >= 16:
            del _choices[next(iter(_choices))]
        _choices[handle] = (time.monotonic() + 600, str(file))
    return {"selection": handle, "filename": file.name}


def identity(handle):
    if not handle:
        return None
    with _lock:
        expiry, key = _choices.get(handle, (0, None))
        if time.monotonic() >= expiry:
            _choices.pop(handle, None)
            raise SetupError(
                "Select your key file again. The choice expires after 10 minutes."
            )
        return key


def has_trust_record(p):
    known = Path(
        os.getenv("INFRADNA_KNOWN_HOSTS", Path.home() / ".ssh" / "known_hosts")
    )
    system_dir = (
        Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "ssh"
        if os.name == "nt"
        else Path("/etc/ssh")
    )
    for file in (
        known,
        Path.home() / ".ssh" / "known_hosts2",
        system_dir / "ssh_known_hosts",
        system_dir / "ssh_known_hosts2",
    ):
        if not file.exists():
            continue
        result = subprocess.run(
            ["ssh-keygen", "-F", lookup_name(p), "-f", str(file)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        if result.returncode != 1:
            return True
    return False


def verify_key(p, fingerprint):
    if has_trust_record(p):
        raise SetupError(
            "An SSH trust record already exists. Leave the fingerprint blank to use it. Investigate changed host keys before reconnecting."
        )
    public = server_identity(p)
    if not secrets.compare_digest(fingerprint, public.fingerprint):
        raise SetupError(
            "Server fingerprint mismatch. Stop and independently verify the address and ED25519 host fingerprint."
        )
    return public.get_name() + " " + public.get_base64()


def server_identity(p):
    # Negotiate the host identity only. No private key or authentication is
    # offered before the independently supplied fingerprint matches.
    import paramiko

    try:
        with socket.create_connection((p.host, p.port), timeout=6) as sock:
            with paramiko.Transport(sock) as transport:
                transport.get_security_options().key_types = ("ssh-ed25519",)
                transport.set_log_channel("infradna.host_verification")
                transport.start_client(timeout=7)
                return transport.get_remote_server_key()
    except (paramiko.SSHException, OSError, EOFError):
        raise SetupError(
            "Unable to verify ED25519. Check the SSH port, EC2 security group, and network route, or use a trusted known_hosts entry."
        ) from None


def login_diagnostic(p, exc):
    """Classify the local key after one login failure, without another network attempt."""
    if isinstance(exc, NegotiationError):
        return "OpenSSH and the server could not negotiate a supported signature algorithm. Check the server's SSH configuration."
    if isinstance(exc, AgentError):
        return "SSH agent signing failed or too many identities were offered. Unlock the matching key and select it explicitly."
    if isinstance(exc, SignatureError):
        return "OpenSSH could not sign the login request. Check whether the selected key is unlocked and its public key matches."
    if not p.key:
        return "SSH authentication failed with the agent or default identities. Select your private key explicitly or unlock it in the local SSH agent."
    if not Path(p.key).is_file():
        return "The selected key has moved or is no longer accessible. Select it again."
    try:
        check = subprocess.run(
            ["ssh-keygen", "-y", "-P", "", "-f", p.key],
            env=dict(os.environ, LC_ALL="C", SSH_ASKPASS_REQUIRE="never"),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired):
        return "SSH authentication failed and the local key check could not run. Verify that ssh-keygen is installed."
    if check.returncode:
        details = check.stderr.lower()
        if b"permissions" in details or b"permission denied" in details:
            return "OpenSSH cannot use this file's permissions. Check that your account can read it and other users cannot. InfraDNA did not change permissions."
        if b"passphrase" in details or b"encrypted" in details:
            return "This key requires a passphrase. Unlock it locally with ssh-add, then retry using the SSH agent. Do not paste the passphrase here."
        return "OpenSSH cannot read this file as a private key. Select the original private PEM or OpenSSH file, not a .pub or PuTTY .ppk file."
    if isinstance(exc, KeyAccessError):
        return "The private key is readable, but SSH failed to load it. Check for a mismatched adjacent .pub file or an SSH agent conflict."
    return (
        f"OpenSSH can read the key, but the server did not authenticate {p.user}@{p.host} on port {p.port}. "
        "Check the address, account and authorized key against your working client. InfraDNA uses a direct connection without SSH config aliases or jump hosts."
    )


def connect(form):
    if form.key is not None or form.server_key is not None or form.id == "local":
        raise ValueError
    if not _connecting.acquire(blocking=False):
        raise SetupError("Two connection checks are active. Please retry shortly.")
    try:
        saved = profiles()
        old = saved.get(form.id)
        if old and not form.update:
            raise SetupError(
                "Profile name already exists. Choose a different name or change that profile’s key."
            )
        p = Profile(
            id=form.id,
            user=form.user,
            host=form.host,
            port=form.port,
            key=identity(form.selection),
        )
        if form.update and (
            not old or (old.host, old.user, old.port) != (p.host, p.user, p.port)
        ):
            raise SetupError(
                "The existing server and SSH user cannot be changed. Create a new profile."
            )
        pins = {
            item.server_key
            for item in saved.values()
            if item.server_key
            and (item.host.lower(), item.port) == (p.host.lower(), p.port)
        }
        if len(pins) > 1:
            raise SetupError(
                "Conflicting host keys are saved for this address. Verify the server independently."
            )
        if pins:
            p.server_key = pins.pop()
        source = "saved key" if p.server_key else "OpenSSH"
        if form.fingerprint:
            if p.server_key:
                raise SetupError(
                    "This server is already pinned. Leave the fingerprint blank."
                )
            p.server_key = verify_key(p, form.fingerprint)
            source = "manual fingerprint"
        elif form.auto_ec2 and not p.server_key and not has_trust_record(p):
            p.server_key = verify_key(p, ec2.fingerprint(p.host))
            source = "AWS EC2"
        elif form.preview_unknown and not p.server_key and not has_trust_record(p):
            return {
                "confirmation_required": True,
                "fingerprint": server_identity(p).fingerprint,
                "host": p.host,
                "port": p.port,
            }
        execute(p, ["hostname"], 10)
        if old:
            replace_credentials(old, p)
        else:
            register(p)
        with _lock:
            _choices.pop(form.selection, None)
        return {"id": p.id, "verified_by": source}
    except ec2.LookupFailed as exc:
        raise SetupError(
            f"{exc} Turn off AWS verification to review the host fingerprint yourself."
        ) from None
    except HostVerificationError:
        raise SetupError(
            "SSH could not verify the expected ED25519 or known host key. Check the address and investigate any changed server key before reconnecting."
        ) from None
    except AuthenticationError as exc:
        raise SetupError(login_diagnostic(p, exc)) from None
    except (TimeoutError, ConnectionError, subprocess.TimeoutExpired):
        raise SetupError(
            "SSH timed out or could not connect. Check the address, port, VPN and EC2 security group."
        ) from None
    except (FileNotFoundError, PermissionError):
        raise SetupError(
            "Check that OpenSSH is installed and the selected file is accessible."
        ) from None
    finally:
        _connecting.release()
