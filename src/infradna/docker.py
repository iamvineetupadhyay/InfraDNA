"""Docker templates are evaluated on the target. No environment values leave it."""

import ipaddress
import json
import re

from .transport import AuthenticationError, Cancelled

FORMAT = "\t".join(
    [
        "{{json .Name}}",
        "{{json .Config.Image}}",
        "{{json .HostConfig.RestartPolicy.Name}}",
        "{{json .HostConfig.RestartPolicy.MaximumRetryCount}}",
        "{{json .NetworkSettings.Ports}}",
        *[
            '{{json (index .Config.Labels "com.docker.compose.' + label + '")}}'
            for label in ("project", "service", "container-number")
        ],
        "{{json .Image}}",
        "{{json .State.Status}}",
        "{{json .HostConfig.PortBindings}}",
        '{{range .Config.Env}}{{$pair := split . "="}}{{if gt (len $pair) 1}}{{json (index $pair 0)}} {{end}}{{end}}',
        "{{range $key,$v := .NetworkSettings.Networks}}{{json $key}} {{end}}",
        '{{range .Mounts}}{{json .Type}} {{if eq .Type "volume"}}{{json .Name}}{{else if eq .Type "bind"}}{{json .Source}}{{else}}""{{end}} {{json .Destination}} {{json .RW}} {{end}}END',
    ]
)
DIGEST = "{{json .Id}}\t{{json .RepoDigests}}"


def values(raw):
    decoder = json.JSONDecoder()
    i = 0
    while i < len(raw):
        if raw[i].isspace():
            i += 1
            continue
        value, i = decoder.raw_decode(raw, i)
        yield value


def bindings(raw):
    result = set()
    for target, items in (raw or {}).items():
        if (
            not re.fullmatch(r"\d{1,5}/(tcp|udp|sctp)", target)
            or not 0 < int(target.split("/")[0]) <= 65535
        ):
            raise ValueError
        for item in items or []:
            host = str(ipaddress.ip_address(item.get("HostIp") or "0.0.0.0"))
            port = int(item["HostPort"] or 0)
            if not 0 <= port <= 65535:
                raise ValueError
            result.add(f"{host}:{port}:{target}")
    return sorted(result)


def discover(run, add, link, clean, s):
    def query(*args):
        return run("docker", "--host", "unix:///var/run/docker.sock", *args)

    ids = query("ps", "-aq", "--no-trunc").split()
    if not all(re.fullmatch("[a-f0-9]{64}", i) for i in ids):
        raise ValueError
    partial = len(ids) > 256
    images = {}
    for start in range(0, min(len(ids), 256), 32):
        batch = ids[start : start + 32]
        rows = query("container", "inspect", "--format", FORMAT, *batch).splitlines()
        partial |= len(rows) != len(batch)
        for row in rows:
            try:
                *cols, env, nets, mounts = row.split("\t")
                (
                    name,
                    image,
                    restart,
                    retries,
                    ports,
                    project,
                    service,
                    replica,
                    image_id,
                    state,
                    configured,
                ) = map(json.loads, cols)
                logical = (
                    "/".join(map(clean, [project, service, replica]))
                    if project and service and replica
                    else None
                )
                mapped = bindings(ports) if state == "running" else []
                saved = bindings(configured) if state != "running" or not mapped else []
                if state == "running" and saved and not mapped:
                    partial = True
                networks = sorted(map(clean, values(nets)))
                fields = list(values(mounts.removesuffix("END")))
                if len(fields) % 4 or not mounts.endswith("END"):
                    raise ValueError
                volumes = sorted(
                    [clean(t), clean(n), clean(dest), bool(rw)]
                    for t, n, dest, rw in zip(*[iter(fields)] * 4, strict=True)
                )
                keys = sorted(
                    {
                        k
                        for k in values(env)
                        if re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,95}", k)
                    }
                )
                if not re.fullmatch("sha256:[0-9a-f]{64}", image_id):
                    raise ValueError
                x = add(
                    "container",
                    name.lstrip("/"),
                    logical,
                    image=clean(image),
                    image_id=image_id,
                    restart=clean(restart),
                    restart_retries=int(retries),
                    ports=mapped,
                    **({"configured_ports": saved} if saved else {}),
                    networks=networks,
                    mounts=volumes,
                    environment_keys=keys,
                    state=clean(state),
                )
                ref = add("image", image, identity=clean(image) + "@" + image_id)
                images.setdefault(image_id, []).append((x, ref))
                link(x, ref, "uses", "Docker image reference")
                for n in networks:
                    link(x, add("network", n), "joins", "Docker network attachment")
                for t, n, _, _ in volumes:
                    if t == "volume" and n:
                        link(x, add("volume", n), "mounts", "Docker mount")
                for b in saved:
                    link(
                        x,
                        add("binding", b),
                        "configured-port",
                        "Docker host configuration only. Publication unverified.",
                        "configured",
                    )
                for b in mapped:
                    link(x, add("binding", b), "publishes", "Docker port mapping")
            except (ValueError, TypeError, KeyError, AttributeError):
                partial = True
    for start in range(0, len(images), 32):
        group = sorted(images)[start : start + 32]
        try:
            rows = query("image", "inspect", "--format", DIGEST, *group).splitlines()
            partial |= len(rows) != len(group)
            for row in rows:
                image_id, digests = map(json.loads, row.split("\t"))
                safe = sorted(
                    clean(d)
                    for d in digests or []
                    if re.fullmatch(r"[a-zA-Z0-9./:_-]+@sha256:[0-9a-f]{64}", d)
                    and clean(d) == d
                )
                for x, ref in images[image_id]:
                    s.assets[ref].attributes["digests"] = safe
                    if safe:
                        image = s.assets[x].attributes["image"]
                        repo = re.sub(r":[^/:]+$", "", image.split("@")[0])
                        match = next((d for d in safe if d.split("@")[0] == repo), None)
                        if match:
                            s.assets[x].attributes["digest"] = match
        except (AuthenticationError, Cancelled):
            raise
        except Exception:
            partial = True
    # Keep resources that are currently unattached, including stopped projects.
    for kind in ("image", "network", "volume"):
        try:
            if kind == "image":
                rows = query(
                    "image",
                    "ls",
                    "--no-trunc",
                    "--format",
                    "{{.ID}}\t{{.Repository}}\t{{.Tag}}",
                ).splitlines()
                for row in rows:
                    identity, repo, tag = row.split("\t")
                    if not re.fullmatch("sha256:[a-f0-9]{64}", identity):
                        raise ValueError
                    name = clean(repo + ":" + tag) if repo != "<none>" else identity
                    key = f"{s.host_id}:image:{name}@{identity}"
                    if key not in s.assets:
                        add("image", name, identity=name + "@" + identity)
            else:
                rows = query(
                    kind, "ls", "--format", "{{.Name}}\t{{.Driver}}"
                ).splitlines()
                for row in rows:
                    name, driver = row.split("\t")
                    add(kind, name, driver=clean(driver))
        except (AuthenticationError, Cancelled):
            raise
        except Exception:
            partial = True
    return "partial" if partial else "success"
