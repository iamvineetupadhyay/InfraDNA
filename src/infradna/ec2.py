"""Read a single authorized instance's public host identity via the local AWS CLI."""

import base64
import binascii
import ipaddress
import json
import os
import re
import subprocess


class LookupFailed(Exception):
    """Messages are displayed to the user. Never include raw AWS responses."""


def _query(*args):
    env = dict(
        os.environ,
        AWS_PAGER="",
        AWS_CLI_AUTO_PROMPT="off",
        AWS_MAX_ATTEMPTS="2",
        AWS_EC2_METADATA_DISABLED="true",
        AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
        AWS_CLI_FILE_ENCODING="UTF-8",
        PYTHONIOENCODING="utf-8",
    )
    try:
        result = subprocess.run(
            [
                "aws",
                "ec2",
                *args,
                "--output",
                "json",
                "--no-cli-pager",
                "--no-cli-auto-prompt",
                "--cli-connect-timeout",
                "4",
                "--cli-read-timeout",
                "6",
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=16,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except FileNotFoundError:
        raise LookupFailed("Install AWS CLI v2 for EC2 verification.") from None
    except (subprocess.TimeoutExpired, OSError):
        raise LookupFailed(
            "AWS CLI could not complete the lookup. Check connectivity and sign-in."
        ) from None
    if result.returncode:
        if (
            b"AccessDenied" in result.stderr
            or b"UnauthorizedOperation" in result.stderr
        ):
            raise LookupFailed(
                "AWS denied the lookup. Check ec2:DescribeInstances and ec2:GetConsoleOutput permissions."
            )
        raise LookupFailed(
            "AWS verification is unavailable. Check your local AWS CLI sign-in and region."
        )
    try:
        if len(result.stdout) > 1024 * 1024:
            raise ValueError
        return json.loads(result.stdout)
    except ValueError:
        raise LookupFailed("AWS returned an unreadable response.") from None


def console_fingerprint(output):
    if not isinstance(output, str) or not output:
        raise LookupFailed("The instance console has no boot log yet.")
    if "BEGIN SSH HOST KEY FINGERPRINTS" not in output:
        try:
            output = base64.b64decode(output.strip(), validate=True).decode(
                "utf-8", errors="replace"
            )
        except (binascii.Error, ValueError):
            raise LookupFailed("The EC2 log has no host fingerprint block.") from None
    values = set()
    inside = False
    for line in output.splitlines():
        if "BEGIN SSH HOST KEY FINGERPRINTS" in line:
            if inside:
                raise LookupFailed("The EC2 host fingerprint block is incomplete.")
            inside = True
        elif "END SSH HOST KEY FINGERPRINTS" in line:
            inside = False
        elif inside and "(ED25519)" in line:
            values.update(re.findall(r"(?<!\S)SHA256:[A-Za-z0-9+/]{43}(?=\s)", line))
    if inside or len(values) != 1:
        raise LookupFailed(
            "No unique ED25519 fingerprint was found in the EC2 boot log."
        )
    return values.pop()


def fingerprint(host):
    # Never resolve arbitrary DNS aliases or enumerate accounts or regions.
    address = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        if address.endswith((".amazonaws.com", ".amazonaws.com.cn")):
            field, attribute = "dns-name", "PublicDnsName"
        elif address.endswith((".compute.internal", ".ec2.internal")):
            field, attribute = "private-dns-name", "PrivateDnsName"
        else:
            raise LookupFailed(
                "Use the instance IP or EC2 DNS name for AWS verification."
            ) from None
    else:
        if ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_unspecified:
            raise LookupFailed("Use an EC2 instance address for AWS verification.")
        address = str(ip)
        if ip.version == 6:
            field, attribute = "ipv6-address", "Ipv6Address"
        elif ip.is_private:
            field, attribute = "private-ip-address", "PrivateIpAddress"
        else:
            field, attribute = "ip-address", "PublicIpAddress"
    result = _query(
        "describe-instances",
        "--filters",
        f"Name={field},Values={address}",
        "Name=instance-state-name,Values=running",
        "--no-paginate",
        "--query",
        f"{{Matches:Reservations[].Instances[].{{Id:InstanceId,Address:{attribute}}},Next:NextToken}}",
    )
    matches = result.get("Matches") if isinstance(result, dict) else None
    if (
        not isinstance(matches, list)
        or len(matches) != 1
        or result.get("Next")
        or not isinstance(matches[0], dict)
        or matches[0].get("Address") != address
        or not re.fullmatch(
            r"i-(?:[0-9a-f]{8}|[0-9a-f]{17})", str(matches[0].get("Id"))
        )
    ):
        raise LookupFailed(
            "No unique running EC2 instance matches this address. Check the AWS account, region and address."
        )
    instance = matches[0]["Id"]
    console = _query(
        "get-console-output",
        "--instance-id",
        instance,
        "--query",
        "{Id:InstanceId,Log:Output}",
    )
    if not isinstance(console, dict) or console.get("Id") != instance:
        raise LookupFailed("AWS did not return the expected instance identity.")
    return console_fingerprint(console.get("Log"))
