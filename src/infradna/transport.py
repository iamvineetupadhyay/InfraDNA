"""Transport for the internal, fixed collector argument vectors."""

import os
import shlex
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

LIMIT = 2 * 1024 * 1024


class AuthenticationError(Exception):
    pass


class HostVerificationError(AuthenticationError):
    pass


class KeyAccessError(AuthenticationError):
    pass


class AgentError(AuthenticationError):
    pass


class SignatureError(AuthenticationError):
    pass


class NegotiationError(AuthenticationError):
    pass


class Unavailable(Exception):
    pass


class Cancelled(Exception):
    pass


def execute(profile, args, timeout, *, cancel=None):
    known = os.getenv("INFRADNA_KNOWN_HOSTS")
    if profile and profile.server_key:
        with tempfile.TemporaryDirectory() as folder:
            pinned = Path(folder) / "known_hosts"
            pinned.write_text(
                f"{lookup_name(profile)} {profile.server_key}\n", encoding="ascii"
            )
            return _execute(profile, args, timeout, cancel, str(pinned))
    return _execute(profile, args, timeout, cancel, known)


def lookup_name(profile):
    return profile.host if profile.port == 22 else f"[{profile.host}]:{profile.port}"


def _execute(profile, args, timeout, cancel, known):
    deadline = time.monotonic() + timeout
    if cancel and cancel.is_set():
        raise Cancelled
    if profile:
        ssh = [
            "ssh",
            "-F",
            "none",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UpdateHostKeys=no",
            "-o",
            "ForwardAgent=no",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ConnectTimeout=" + str(max(1, int(timeout))),
            "-p",
            str(profile.port),
            "-l",
            profile.user,
        ]
        if profile.key:
            if not Path(profile.key).is_file():
                raise KeyAccessError
            ssh.extend(["-i", profile.key, "-o", "IdentitiesOnly=yes"])
        if known:
            file = Path(known).resolve().as_posix()
            if not Path(file).is_file() or any(ch in file for ch in '"\r\n%$'):
                raise HostVerificationError
            ssh.extend(
                [
                    "-o",
                    f'UserKnownHostsFile="{file}"',
                    "-o",
                    "GlobalKnownHostsFile=none",
                ]
            )
        args = [*ssh, profile.host, "LC_ALL=C " + shlex.join(args)]
    elif sys.platform != "linux":
        raise ValueError("Local collection requires Linux")
    env = dict(os.environ, LC_ALL="C")
    if not profile:
        env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        for k in ("DOCKER_CONTEXT", "DOCKER_HOST", "SYSTEMD_HOST", "SYSTEMD_MACHINE"):
            env.pop(k, None)
    with subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    ) as proc:
        data = {}

        def read(pipe, key):
            data[key] = pipe.read(LIMIT + 1)
            if len(data[key]) > LIMIT:
                proc.kill()

        threads = [
            threading.Thread(target=read, args=(pipe, k), daemon=True)
            for pipe, k in ((proc.stdout, "out"), (proc.stderr, "err"))
        ]
        for t in threads:
            t.start()
        try:
            while True:
                if cancel and cancel.is_set():
                    raise Cancelled
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                try:
                    proc.wait(timeout=min(0.1, remaining))
                    break
                except subprocess.TimeoutExpired:
                    continue
        except BaseException:
            proc.kill()
            proc.wait()
            raise
        finally:
            for t in threads:
                t.join(timeout=1)
        if len(data) != 2:
            raise TimeoutError
        if any(len(x) > LIMIT for x in data.values()):
            raise OverflowError
        if proc.returncode:
            err = data["err"].lower()
            if profile and proc.returncode == 255:
                if b"no mutual signature" in err or b"no matching host key type" in err:
                    raise NegotiationError
                if b"host key" in err or b"identification has changed" in err:
                    raise HostVerificationError
                if (
                    b"agent refused" in err
                    or b"too many authentication failures" in err
                ):
                    raise AgentError
                if b"sign_and_send_pubkey: signing failed" in err:
                    raise SignatureError
                if any(
                    x in err
                    for x in (
                        b"bad permissions",
                        b"unprotected private key",
                        b"invalid format",
                        b"load key",
                    )
                ):
                    raise KeyAccessError
                if any(
                    m in err
                    for m in (
                        b"permission denied",
                        b"host key",
                        b"identification has changed",
                        b"authentication",
                        b"no matching host",
                    )
                ):
                    raise AuthenticationError
                raise ConnectionError
            if b"permission denied" in err or b"operation not permitted" in err:
                raise PermissionError
            if proc.returncode == 127 or any(
                m in err
                for m in (
                    b"no such file",
                    b"not been booted with systemd",
                    b"cannot connect to the docker daemon",
                )
            ):
                raise Unavailable
            raise RuntimeError
        return data["out"].decode().strip()
