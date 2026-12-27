import hashlib
import json
import re

import yaml

from .topology import application_edges, application_ids, port_plan, running


def render(s, fmt):
    data = s.model_dump_json(indent=2)
    if fmt == "json":
        return data
    if fmt == "markdown":
        lines = [
            f"# InfraDNA · {s.host_id}",
            str(s.captured_at_utc),
            "Sensitive inventory. Review before sharing.",
            "## Coverage",
        ]
        lines.extend(f"- {k} — {v}" for k, v in s.collector_status.items())
        if s.findings:
            lines.append("## Findings")
            lines.extend("- " + f.summary for f in s.findings)
        lines.append("## Inventory")
        for a in s.assets.values():
            lines.append(
                f"### {a.type}\n\n    {json.dumps(a.model_dump(), ensure_ascii=False)}\n"
            )
        lines.append("## Relationships")
        lines.extend("    " + e.model_dump_json() for e in s.relationships)
        return "\n\n".join(lines)
    if fmt in ("mermaid", "mermaid-full"):
        visible = application_ids(s) if fmt == "mermaid" else sorted(s.assets)
        ids = {k: f"n{i}" for i, k in enumerate(visible)}
        lines = ["flowchart LR"]
        for k, a in s.assets.items():
            if k not in ids:
                continue
            caption = a.name
            if a.type == "container":
                caption += " (" + a.attributes.get("state", "unknown") + ")"
            if a.type == "socket" and a.attributes.get("processes"):
                caption += " / " + ", ".join(a.attributes["processes"])
            label = re.sub("[^A-Za-z0-9 ._:/(),-]", "_", caption)
            lines.append(f'  {ids[k]}["{a.type}: {label}"]')
        for e in application_edges(s, visible) if fmt == "mermaid" else s.relationships:
            if e.source_id not in ids or e.target_id not in ids:
                continue
            lines.append(
                f"  {ids[e.source_id]} -->|{e.kind} · {e.confidence}| {ids[e.target_id]}"
            )
        return "\n".join(lines)
    if fmt != "compose":
        raise ValueError
    plan, warnings = port_plan(s)
    warnings.extend(
        f.summary
        for f in s.findings
        if f.category == "recovery" and f.evidence_reference == "derived"
    )
    excluded = sum(a.type == "container" and not running(a) for a in s.assets.values())
    if excluded:
        warnings.append(
            f"Skipped {excluded} non-running or unknown-state containers. Their configured ports were not restored."
        )
    doc = {"services": {}, "networks": {}, "volumes": {}}

    def valid(name):
        return re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name)

    for asset_id, a in s.assets.items():
        if not running(a):
            continue
        if not valid(a.name):
            warnings.append("A container with an unsafe or redacted name was omitted.")
            continue
        d = a.attributes
        prefix = (
            "INFRA_" + hashlib.sha256(a.name.encode()).hexdigest()[:10].upper() + "_"
        )
        image = d.get("digest") or d["image"]
        if not re.fullmatch(r"[a-zA-Z0-9._:/-]+(?:@sha256:[a-f0-9]{64})?", image):
            image = "${" + prefix + "IMAGE:?Supply image}"
        if "@sha256:" not in image:
            warnings.append(
                a.name + " has no verified repository digest. Confirm the image."
            )
        restart = (
            d["restart"]
            if d["restart"] in ("always", "no", "on-failure", "unless-stopped")
            else "no"
        )
        if restart == "on-failure" and d.get("restart_retries", 0) > 0:
            restart += ":" + str(d["restart_retries"])
        service = doc["services"][a.name] = dict(
            container_name=a.name, image=image, restart=restart
        )
        for key in d.get("environment_keys", []):
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,95}", key):
                service.setdefault("environment", {})[key] = (
                    "${" + prefix + key + ":?Supply " + key + "}"
                )
        for ip, hp, target in plan.get(asset_id, []):
            if ip.is_unspecified:
                warnings.append(
                    f"{a.name} binds all interfaces on port {hp}. Verify exposure."
                )
            addr = f"[{ip}]" if ip.version == 6 else str(ip)
            service.setdefault("ports", []).append(f"{addr}:{hp}:{target}")
        if d.get("configured_ports"):
            warnings.append(
                a.name
                + " has unverified port settings. No unverified bindings exported."
            )
        if d["networks"] in (["bridge"], ["none"]):
            service["network_mode"] = d["networks"][0]
        for n in d["networks"]:
            if n in ("bridge", "host", "none"):
                warnings.append(
                    a.name + " uses " + n + " networking. Recheck manually."
                )
            if valid(n) and n not in ("bridge", "host", "none"):
                service.setdefault("networks", []).append(n)
                doc["networks"][n] = {"external": True}
        for i, (t, n, dest, rw) in enumerate(d["mounts"]):
            if t == "bind" and dest.startswith("/"):
                warnings.append(
                    a.name + " requires a verified host path for mount " + str(i) + "."
                )
                service.setdefault("volumes", []).append(
                    dict(
                        type="bind",
                        source="${" + prefix + "BIND_" + str(i) + ":?Verify host path}",
                        target=dest,
                        read_only=not rw,
                        bind={"create_host_path": False},
                    )
                )
                continue
            if t != "volume" or not valid(n) or not dest.startswith("/"):
                warnings.append(
                    a.name + " has an unsupported or redacted mount. Review manually."
                )
                continue
            service.setdefault("volumes", []).append(
                dict(type="volume", source=n, target=dest, read_only=not rw)
            )
            doc["volumes"][n] = {"external": True}
    if not doc["services"]:
        warnings.append(
            "No supported workloads were captured. This file has no runnable services."
        )
    return (
        "# NON-PRODUCTION draft. Verify images, registry access, bindings, external networks and backups.\n# Running Docker containers only. Host services and Nginx routes are not reconstructed.\n# Supply secrets, environment, build contexts, host paths and missing settings manually. No data included.\n# Docker coverage: "
        + s.collector_status.get("docker", "not selected")
        + "\n"
        + "".join("# " + w + "\n" for w in dict.fromkeys(warnings))
        + yaml.safe_dump(doc)
    )
