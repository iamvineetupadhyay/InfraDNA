"""Deterministic interpretation of collected evidence, including v0.1 snapshots."""

import re
from collections import defaultdict
from ipaddress import ip_address

from .store import Edge, Finding


def running(asset):
    return asset.type == "container" and asset.attributes.get("state") == "running"


def binding(value):
    host, port, dest = value.rsplit(":", 2)
    if (
        not re.fullmatch(r"\d{1,5}/(?:tcp|udp|sctp)", dest)
        or not 0 < int(dest.split("/")[0]) < 65536
    ):
        raise ValueError
    if not re.fullmatch(r"\d{1,5}", port) or not 0 < int(port) < 65536:
        raise ValueError
    return ip_address(host), int(port), dest


def port_plan(s):
    """Remove every side of a conflicting host bind, never choose a winner."""
    groups = defaultdict(list)
    warnings = []
    ports = defaultdict(list)
    for key, a in s.assets.items():
        if not running(a):
            continue
        for value in sorted(set(a.attributes.get("ports", []))):
            try:
                ip, port, target = binding(value)
            except ValueError:
                warnings.append(a.name + " has an unresolved port mapping.")
                continue
            groups[port, target.split("/")[1], ip.version].append((key, ip, target))
    for (port, proto, family), claims in sorted(groups.items()):
        counts = defaultdict(int)
        wildcard = any(ip.is_unspecified for _, ip, _ in claims)
        for _, ip, _ in claims:
            counts[ip] += 1
        conflict = False
        for k, ip, target in claims:
            if (wildcard and len(claims) > 1) or counts[ip] > 1:
                conflict = True
                continue
            ports[k].append((ip, port, target))
        if conflict:
            warnings.append(
                f"Conflicting IPv{family} bindings on {port}/{proto} omitted. Assign distinct host ports before use."
            )
    return ports, warnings


def local_endpoint(host, local):
    if host == "localhost":
        return {"127.0.0.1", "::1"}
    try:
        ip = ip_address(host)
    except ValueError:
        return set()
    return {str(ip)} if ip.is_loopback or str(ip) in local else set()


def accepts(bind, targets):
    if bind == "*":
        return bool(targets)
    try:
        ip = ip_address(bind)
    except ValueError:
        return False
    return str(ip) in targets or (
        ip.is_unspecified and any(ip_address(t).version == ip.version for t in targets)
    )


def enrich(s):
    """Upgrade a freshly parsed copy in memory. Never rewrite archived snapshot rows."""
    assets = s.assets
    local = set()
    sockets = defaultdict(list)
    bindings = defaultdict(list)
    names = defaultdict(set)
    active = set()
    stopped = 0
    missing = 0
    for key, a in assets.items():
        d = a.attributes
        if a.type == "interface":
            for raw in d.get("addresses", []):
                try:
                    local.add(str(ip_address(raw.split("/")[0])))
                except ValueError:
                    continue
        if a.type == "socket":
            proto, _, address = a.name.partition(" ")
            host = address.rpartition(":")[0].strip("[]").split("%")[0]
            sockets[proto, d.get("port")].append((key, host))
            if not d.get("processes") or d.get("partial_owners"):
                missing += 1
        if a.type == "container":
            if running(a):
                names[a.name.lower()].add(key)
                active.update(d.get("ports", []))
            else:
                stopped += 1
                if d.get("ports"):
                    d["configured_ports"] = sorted(
                        set(d.get("configured_ports", []) + d["ports"])
                    )
                    d["ports"] = []

    # Old releases treated stopped Docker port settings as observed publications.
    edges = {}
    grouped = set()
    for e in s.relationships:
        src = assets[e.source_id]
        if e.confidence == "inferred" and src.type in {"binding", "upstream"}:
            continue
        if e.kind == "balances":
            grouped.add(e.source_id)
        if src.type == "container" and not running(src):
            if e.kind in {"publishes", "configured-port", "joins", "mounts"}:
                e.confidence = "configured"
                if e.kind in {"publishes", "configured-port"}:
                    e.kind = "configured-port"
                e.evidence = "Docker configuration only. Container is not running."
        edges[e.source_id, e.kind, e.target_id] = e

    # Only associate services when the kernel identifies their socket cgroup.
    for (proto, port), rows in sockets.items():
        for key, _ in rows:
            for unit in assets[key].attributes.get("service_units", []):
                source = f"{s.host_id}:service:{unit}"
                if source in assets and len(edges) < 50000:
                    edges[source, "socket-group", key] = Edge(
                        source_id=source,
                        target_id=key,
                        kind="socket-group",
                        confidence="observed",
                        collector="network",
                        evidence="Socket cgroup reported by ss. Process ownership is separate.",
                    )

    # Derive candidates from local addresses only. Never resolve DNS or probe a service.
    def infer(source, target, evidence):
        if len(edges) >= 50000:
            return
        edges[source, "matches", target] = Edge(
            source_id=source,
            target_id=target,
            kind="matches",
            confidence="inferred",
            evidence=evidence,
            collector=assets[source].collector,
        )

    for key, a in assets.items():
        if a.type != "binding" or a.name not in active:
            continue
        try:
            ip, port, dest = binding(a.name)
        except ValueError:
            continue
        proto = dest.split("/")[1]
        bindings[proto, port].append((key, str(ip)))
        for socket, host in sockets[proto, port]:
            if host == str(ip) or (host == "*" and ip.is_unspecified):
                infer(
                    key,
                    socket,
                    "Same listening address, protocol and port. Ownership unverified.",
                )
    unresolved = 0
    outside_docker = 0
    for key, a in assets.items():
        if a.type != "upstream" or key in grouped:
            continue
        m = re.fullmatch(
            r"(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9._-]+)(?::([0-9]{1,5}))?", a.name
        )
        if not m:
            continue
        host = m[1].strip("[]").lower()
        targets = local_endpoint(host, local)
        if not targets:
            if host != "[redacted]" and len(names.get(host, ())) == 1:
                infer(
                    key,
                    next(iter(names[host])),
                    "Upstream hostname equals a running container name. DNS and connectivity unverified.",
                )
            continue
        if not m[2]:
            continue
        port = int(m[2])
        matched = set()
        for candidates, why in (
            (sockets, "listening TCP socket"),
            (bindings, "running Docker publication"),
        ):
            for identifier, addr in candidates["tcp", port]:
                if accepts(addr, targets):
                    infer(
                        key,
                        identifier,
                        f"Local upstream address and port match a {why}. Traffic unverified.",
                    )
                    matched.add(assets[identifier].type)
        if not matched:
            unresolved += 1
        elif matched == {"socket"}:
            outside_docker += 1

    s.relationships = [edges[k] for k in sorted(edges)]
    s.findings = [
        f
        for f in s.findings
        if f.evidence_reference != "derived"
        and not f.summary.startswith(
            (
                "Some socket owners were not visible.",
                "network · partial.",
                "nginx · partial.",
            )
        )
    ]

    def note(category, summary, severity="warning"):
        s.findings.append(
            Finding(
                category=category,
                severity=severity,
                summary=summary,
                evidence_reference="derived",
            )
        )

    if stopped:
        note(
            "docker",
            f"Recovery skipped {stopped} {'container' if stopped == 1 else 'containers'} without a confirmed running state. See Full inventory for their configuration.",
            "info",
        )
    if missing:
        total = sum(len(rows) for rows in sockets.values())
        note(
            "network",
            f"Process names missing or incomplete for {missing} of {total} listeners. A service unit identifies the socket’s group. It cannot confirm a process name.",
        )
    elif s.collector_status.get("network") == "partial" and not any(
        f.category == "network" for f in s.findings
    ):
        note(
            "network",
            "Some network data is missing. Check iproute2 and the scan account's read permissions.",
        )
    if s.collector_status.get("nginx") == "partial" and not any(
        f.category == "nginx" for f in s.findings
    ):
        note(
            "nginx",
            "Only some Nginx directives were understood. Check read access to enabled sites, custom includes and variable proxy_pass targets. Rescan for detailed reasons.",
        )
    if unresolved:
        note(
            "nginx",
            f"We found {unresolved} local Nginx {'endpoint' if unresolved == 1 else 'endpoints'} that lack a matching TCP listener or running port mapping. Check backend and network coverage.",
        )
    if outside_docker:
        note(
            "recovery",
            f"Nginx references {outside_docker} local {'endpoint' if outside_docker == 1 else 'endpoints'} with a listener but without a matching Docker publication. Verify the backend process and how to restore it separately.",
        )
    _, warnings = port_plan(s)
    for warning in warnings:
        note("recovery", warning)
    return s


def application_ids(s):
    """Prioritize active workloads and configured proxy paths without expanding host fan-out."""
    chosen = {
        k
        for k, a in s.assets.items()
        if running(a) or a.type in {"host", "proxy", "upstream"}
    }
    for e in s.relationships:
        if running(s.assets[e.source_id]) and e.kind in {
            "uses",
            "publishes",
            "mounts",
            "joins",
        }:
            chosen.add(e.target_id)
        if s.assets[e.source_id].type == "upstream" and e.confidence == "inferred":
            chosen.add(e.target_id)
    for e in s.relationships:
        if (
            e.source_id in chosen
            and s.assets[e.source_id].type == "binding"
            and e.kind == "matches"
        ):
            chosen.add(e.target_id)
    if not any(s.assets[k].type != "host" for k in chosen):
        chosen.update(
            k
            for k, v in s.assets.items()
            if v.type == "socket"
            or (v.type == "service" and v.attributes.get("state") == "active")
        )
    return sorted(chosen)


def application_edges(s, chosen):
    """Suppress redundant host-to-socket spokes in the application projection only."""
    visible = set(chosen)
    links = [
        e for e in s.relationships if e.source_id in visible and e.target_id in visible
    ]
    connected = {e.target_id for e in links if e.kind != "has"}
    return [e for e in links if e.kind != "has" or e.target_id not in connected]
