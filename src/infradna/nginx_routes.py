"""Build route inventory from structural events emitted by the read-only Nginx collector."""

import json
import re
from collections import Counter, defaultdict

from .nginx_reader import ACTIONS, PASSES

ISSUES = {
    "blocked": "An Nginx include was outside the allowed configuration tree, cyclic, or unsupported.",
    "restricted": "An included Nginx file was missing, unreadable or invalid.",
    "syntax": "Some Nginx blocks could not be interpreted.",
    "missing": "Nginx configuration directories exist but no readable main configuration was found.",
    "limit": "Nginx configuration reached the file, size or directive limit.",
    "dynamic": "A backend was dynamic, redacted or unsupported. The route is listed without an invented destination.",
    "redacted": "Some Nginx names or location patterns could not be recorded safely.",
}
ADDRESS = r"(?:\[[a-fA-F0-9:]+\]|[A-Za-z0-9_.-]+)(?::[0-9]{1,5})?|unix:/[A-Za-z0-9_./-]{1,220}"


def parse(lines, add, link, clean, warn):
    issues = set()
    servers = []
    stack = []
    groups = defaultdict(set)

    def route(path):
        return dict(path=path, actions=set(), destinations=set(), unresolved=False)

    def destination(value):
        if not re.fullmatch(ADDRESS, value) or clean(value) != value:
            return ""
        if not value.startswith("unix:") and (port := re.search(r":(\d+)$", value)):
            if not 1 <= int(port[1]) <= 65535:
                return ""
        return value

    def location(value):
        # Keep anchors on common regex routes without accepting variable expansions.
        value = value.strip()
        value = "exact " + value[2:] if value.startswith("= ") else value
        body = value.removesuffix("$")
        if (
            not body
            or len(value) > 280
            or clean(body) != body
            or not re.fullmatch(r"[a-zA-Z0-9_:.@*^+?~()|\\[\]{} ,/-]+", body)
        ):
            issues.add("redacted")
            return "[redacted]"
        return value

    for raw in lines:
        op, *args = json.loads(raw)
        if op in ISSUES:
            issues.add(op)
            continue
        if op == "absent":
            continue
        if op == "end":
            if stack:
                stack.pop()
            else:
                issues.add("syntax")
            continue
        context, server, current, group = (
            stack[-1] if stack else ("http", None, None, None)
        )
        if op == "open":
            kind = args[0]
            if len(stack) >= 64:
                issues.add("limit")
                break
            if kind in ("http", "stream", "mail"):
                context = kind
            elif kind == "server":
                current = route("/" if context == "http" else context)
                server = dict(
                    names=set(),
                    listen=set(),
                    context=context,
                    default=current,
                    locations=[],
                )
                servers.append(server)
            elif kind == "location" and server:
                current = route(location(args[1]))
                server["locations"].append(current)
            elif kind == "upstream":
                name = destination(args[1])
                if name:
                    group = (context, name)
                    groups.setdefault(group, set())
                else:
                    issues.add("redacted")
            stack.append((context, server, current, group))
        elif op == "names" and server:
            names = {
                n
                for n in args[0]
                if re.fullmatch(r"[A-Za-z0-9_.*-]{1,253}", n) and clean(n) == n
            }
            if not names or len(names) != len(set(args[0])):
                issues.add("redacted")
            server["names"].update(names)
        elif op == "listen" and server:
            if (
                args[0]
                and re.fullmatch(r"[A-Za-z0-9_.:/\[\]*-]{1,255}", args[0])
                and clean(args[0]) == args[0]
            ):
                server["listen"].add(args[0])
            else:
                issues.add("redacted")
        elif op == "action" and current and args[0] in ACTIONS:
            current["actions"].add(args[0])
        elif op == "destination":
            directive, scheme, value = args
            endpoint = destination(value)
            if directive == "server" and group:
                if endpoint:
                    groups[group].add(endpoint)
                else:
                    issues.add("dynamic")
            elif current and directive in PASSES:
                current["actions"].add(directive)
                if endpoint:
                    current["destinations"].add((directive, scheme, endpoint))
                else:
                    issues.add("dynamic")
                    current["unresolved"] = True
            else:
                issues.add("syntax")
    if stack:
        issues.add("syntax")

    def upstream(context, name):
        # Separate transport contexts so UDP and HTTP groups never share edges.
        return add("upstream", name if context == "http" else context + "/" + name)

    counts = Counter()
    for server in servers:
        context = server["context"]
        names = clean(" ".join(sorted(server["names"])) or "default")
        listen = sorted(server["listen"])
        routes = server["locations"]
        default = server["default"]
        explicit_root = any(r["path"] == "/" for r in routes)
        if (
            not routes
            or default["destinations"]
            or default["actions"] & {"return", "rewrite"}
            or (
                not explicit_root
                and default["actions"] & {"root", "alias", "try_files"}
            )
        ):
            if explicit_root:
                default["path"] = "server default"
            routes = [default, *routes]
        for item in routes:
            path = item["path"]
            caption = names + " " + path.removesuffix("$")
            if listen:
                caption += " (" + ", ".join(listen) + ")"
            caption = clean(caption)
            counts[caption] += 1
            if counts[caption] > 1:
                caption += f" #{counts[caption]}"
            proxy = add(
                "proxy",
                caption,
                server_name=names,
                location=path,
                listen=listen,
                context=context,
                directives=sorted(item["actions"]),
                unresolved=item["unresolved"],
            )
            for directive, scheme, endpoint in sorted(item["destinations"]):
                if (
                    (context, endpoint) not in groups
                    and scheme in ("http", "https")
                    and (":" not in endpoint or endpoint.endswith("]"))
                ):
                    endpoint += ":443" if scheme == "https" else ":80"
                link(
                    proxy,
                    upstream(context, endpoint),
                    "forwards",
                    "Nginx " + directive,
                    "configured",
                )
    for (context, name), members in sorted(groups.items()):
        for member in sorted(members):
            link(
                upstream(context, name),
                upstream(context, member),
                "balances",
                "Nginx upstream server",
                "configured",
            )
    if warn:
        for reason in sorted(issues):
            warn(ISSUES[reason])
    return "partial" if issues else "success"
