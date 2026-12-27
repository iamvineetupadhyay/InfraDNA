"""Join read-only Linux socket evidence. Never retain PIDs, UIDs, inodes or arguments."""

import re
from collections import defaultdict

from .transport import Unavailable

OWNER_CHECK = ("/usr/bin/sudo", "-n", "/usr/bin/ss", "-H", "-lntup")
OPTIONAL_FAILURES = (OSError, RuntimeError, Unavailable, OverflowError, UnicodeError)


def parse(text, clean):
    result = {}
    malformed = False
    for line in text.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6 or parts[0] not in ("tcp", "udp"):
            malformed = True
            continue
        addr = parts[4]
        port = addr.rpartition(":")[2]
        if not port.isdigit() or len(port) > 5 or not 0 < int(port) <= 65535:
            malformed = True
            continue
        entry = result.setdefault(
            (parts[0], addr),
            dict(
                port=int(port),
                names=set(),
                units=set(),
                inodes=set(),
                missing=0,
                sources=set(),
            ),
        )
        detail = parts[6] if len(parts) == 7 else ""
        names = {clean(n) for n in re.findall(r'\("([^"\r\n]+)",pid=\d+', detail)}
        names.discard("[redacted]")
        if names:
            entry["names"].update(names)
            entry["sources"].add("ss")
        else:
            entry["missing"] += 1
            if match := re.search(r"(?:^|\s)ino:([1-9]\d*)\b", detail):
                entry["inodes"].add(match[1])
        if group := re.search(r"(?:^|\s)cgroup:(/\S+)", detail):
            for segment in reversed(group[1].split("/")):
                if re.fullmatch(r"[A-Za-z0-9_.@:+-]{1,200}\.service", segment):
                    unit = clean(segment)
                    if unit != "[redacted]":
                        entry["units"].add(unit)
                    break
    return result, malformed


def lsof_owners(text, clean):
    # In field mode c belongs to the process, i and P to the individual descriptor.
    owners = defaultdict(set)
    name = inode = protocol = ""
    for line in [*text.splitlines(), "p"]:
        if not line:
            continue
        field, value = line[0], line[1:]
        if field in ("p", "f"):
            if (
                name
                and name != "[redacted]"
                and inode.isdigit()
                and protocol in ("tcp", "udp")
            ):
                owners[protocol, inode].add(name)
            inode = protocol = ""
            if field == "p":
                name = ""
        elif field == "c":
            name = clean(value)
        elif field == "i":
            inode = value
        elif field == "P":
            protocol = value.lower()
    return owners


def discover(run, add, clean, warn, *, privileged=False):
    try:
        text = run("ss", "-H", "-lntupe", "--cgroup")
    except (RuntimeError, PermissionError, OverflowError):
        try:
            text = run("ss", "-H", "-lntup")
        except PermissionError:
            text = run("ss", "-H", "-lntu")
    entries, partial = parse(text, clean)
    if any(e["inodes"] for e in entries.values()):
        try:
            owners = lsof_owners(
                run("lsof", "-nP", "-l", "-iTCP", "-iUDP", "-FpcfPi"), clean
            )
        except OPTIONAL_FAILURES:
            owners = {}
        for (proto, _), entry in entries.items():
            for inode in entry["inodes"]:
                if found := owners.get((proto, inode)):
                    entry["names"].update(found)
                    entry["missing"] -= 1
                    entry["sources"].add("lsof")
    if privileged and any(e["missing"] for e in entries.values()):
        try:
            extra, invalid = parse(run(*OWNER_CHECK), clean)
            if invalid or not extra:
                warn(
                    "The authorized socket check returned incomplete data. Earlier listener evidence was retained."
                )
            for key, entry in entries.items():
                # Only enrich endpoints also observed during the original scan.
                other = extra.get(key)
                if entry["missing"] and other and other["names"]:
                    entry["names"].update(other["names"])
                    entry["sources"].add("sudo ss")
                    entry["missing"] = other["missing"]
        except OPTIONAL_FAILURES:
            warn(
                "The optional socket check was denied or unavailable. InfraDNA kept the unprivileged results and did not request a password."
            )
    for (proto, addr), entry in entries.items():
        attrs = dict(port=entry["port"], processes=sorted(entry["names"]))
        if entry["units"]:
            attrs["service_units"] = sorted(entry["units"])
        if entry["sources"]:
            attrs["owner_sources"] = sorted(entry["sources"])
        if entry["missing"]:
            partial = True
            if entry["names"]:
                attrs["partial_owners"] = True
        add("socket", proto + " " + addr, **attrs)
    return "partial" if partial else "success"
