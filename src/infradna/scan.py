import json
import re
import time

from . import docker as engine
from . import listeners
from . import nginx as proxy
from .store import Asset, Edge, Finding, Snapshot
from .topology import enrich
from .transport import AuthenticationError, Cancelled, Unavailable, execute

COLLECTORS = ("system", "resources", "network", "services", "docker", "nginx")
DEFAULTS = (*COLLECTORS[:4], "nginx")


def clean(value):
    if (
        not isinstance(value, str)
        or len(value) > 300
        or re.search(
            r"(?i)(password|token|secret|api.?key|passwd|private.?key|bearer |AKIA[A-Z0-9]{16}|gh[pousr]_|eyJ[A-Za-z0-9_-]{12}|-----BEGIN|://|[=\x00-\x1f$]|[^\s]+:[^/\s]+@)",
            value,
        )
    ):
        return "[redacted]"
    return value


def collect(
    profile,
    selected,
    timeout=10,
    total=60,
    runner=execute,
    *,
    cancel=None,
    progress=None,
    privileged_owners=False,
):
    if not selected or set(selected) - set(COLLECTORS):
        raise ValueError("Invalid collectors")
    failed_connection = False
    s = Snapshot(host_id=profile.id if profile else "local")
    deadline = time.monotonic() + total

    def run(*args):
        nonlocal failed_connection
        if failed_connection:
            raise ConnectionError
        attempts = 1 if args == listeners.OWNER_CHECK else 2
        for attempt in range(attempts):
            if cancel and cancel.is_set():
                raise Cancelled
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            try:
                extra = {"cancel": cancel} if runner is execute else {}
                return runner(profile, list(args), min(timeout, remaining), **extra)
            except ConnectionError:
                if attempt == attempts - 1:
                    failed_connection = True
                    raise

    def warn(reason, category=None):
        s.findings.append(
            Finding(
                severity="warning",
                category=category or current,
                summary=reason,
                evidence_reference=current,
            )
        )

    def add(t, name, identity=None, **attrs):
        # Common systemd units legitimately refer to the password agent.
        if t != "service" or not re.fullmatch(
            r"systemd-ask-password-(console|wall|plymouth)\.service", name
        ):
            name = clean(name)
        k = f"{s.host_id}:{t}:{identity or name}"
        if len(s.assets) >= 20000:
            raise OverflowError
        if k in s.assets and t in {"container", "service", "interface"}:
            s.collector_status[current] = "partial"
            warn("Duplicate or redacted asset names prevented distinct identification.")
            return k
        s.assets[k] = Asset(type=t, name=name, collector=current, attributes=attrs)
        return k

    def link(x, y, kind, evidence, confidence="observed"):
        if len(s.relationships) >= 50000:
            raise OverflowError
        s.relationships.append(
            Edge(
                source_id=x,
                target_id=y,
                kind=kind,
                collector=current,
                evidence=evidence,
                confidence=confidence,
            )
        )

    def system():
        osname = next(
            line[12:].strip('"')
            for line in run("cat", "/etc/os-release").splitlines()
            if line.startswith("PRETTY_NAME=")
        )
        add(
            "host",
            run("hostname"),
            "host",
            os=clean(osname),
            kernel=clean(run("uname", "-r")),
        )

        uptime = run("cat", "/proc/uptime")
        if re.fullmatch(r"[0-9.]+ [0-9.]+", uptime):
            s.observations["uptime_seconds"] = int(float(uptime.split()[0]))

    def resources():
        ram = int(re.search(r"MemTotal:\s*(\d+)", run("cat", "/proc/meminfo"))[1])
        add("resources", "Hardware", cpu_count=int(run("nproc")), memory_kib=ram)
        for row in run("df", "-B1", "--output=size,target").splitlines()[1:]:
            size, path = row.split(None, 1)
            add("filesystem", path, bytes=int(size))

    def network():
        try:
            interfaces = json.loads(run("ip", "-j", "addr"))
        except (Unavailable, FileNotFoundError, PermissionError, ValueError):
            interfaces = []
            s.collector_status[current] = "partial"
            warn(
                "Interface details unavailable. Check iproute2 and network permissions."
            )
        for i in interfaces:
            add(
                "interface",
                i["ifname"],
                addresses=sorted(
                    clean(a["local"]) + "/" + str(int(a["prefixlen"]))
                    for a in i["addr_info"]
                ),
            )
        status = listeners.discover(run, add, clean, warn, privileged=privileged_owners)
        s.collector_status.setdefault(current, status)

    def services():
        for row in run(
            "systemctl",
            "list-units",
            "--type=service",
            "--all",
            "--plain",
            "--no-legend",
            "--no-pager",
        ).splitlines():
            name, _, state, sub, *_ = row.split()
            add("service", name, state=clean(state), substate=clean(sub))

    def docker():
        status = engine.discover(run, add, link, clean, s)
        s.collector_status.setdefault(current, status)

    def nginx():
        text = run("sh", "-c", proxy.SITES)
        if text in ('nginx-events-v1\n["absent"]', "absent"):
            s.findings.append(
                Finding(
                    category="nginx",
                    severity="info",
                    summary="No Nginx configuration was detected in the supported locations.",
                    evidence_reference=current,
                )
            )
            return
        s.collector_status[current] = proxy.routes(text, add, link, clean, warn)

    for current, fn in dict(
        system=system,
        resources=resources,
        network=network,
        services=services,
        docker=docker,
        nginx=nginx,
    ).items():
        if current not in selected:
            continue
        if cancel and cancel.is_set():
            raise Cancelled
        if progress:
            progress(current, "running")
        try:
            fn()
            s.collector_status.setdefault(current, "success")
        except (AuthenticationError, Cancelled):
            raise
        except Exception as exc:
            status = {
                PermissionError: "permission denied",
                Unavailable: "unavailable",
                FileNotFoundError: "unavailable",
                TimeoutError: "timeout",
                ConnectionError: "connection failed",
                OverflowError: "output limit",
            }.get(type(exc), "failed")
            if any(a.collector == current for a in s.assets.values()):
                status = "partial: " + status
            s.collector_status[current] = status
        status = s.collector_status[current]
        if status != "success":
            hint = {
                "timeout": "Increase timeout or check connectivity.",
                "permission denied": "Check the account's read permissions.",
                "unavailable": "Check the utility and service availability.",
                "connection failed": "Verify hostname, SSH port and network route.",
                "output limit": "Collector exceeded the configured safety limit.",
                "partial": "Some facts could not be verified.",
            }.get(
                status.split(": ")[-1],
                "Check the collector prerequisites and output format.",
            )
            warn(f"{current} · {status}. {hint}")
        if progress:
            progress(current, status)
    host = f"{s.host_id}:host:host"

    for key, asset in s.assets.items():
        current = asset.collector
        if host in s.assets and asset.type in {
            "service",
            "container",
            "interface",
            "socket",
            "filesystem",
            "resources",
            "proxy",
        }:
            link(host, key, "has", f"{current} inventory on selected host")
    s.assets = dict(sorted(s.assets.items()))
    return enrich(s)
