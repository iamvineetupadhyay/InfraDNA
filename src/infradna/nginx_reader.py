"""Fixed Python 3 collector. Runs without imports from InfraDNA on the scanned host."""

import fnmatch
import json
import os
import re
import stat
from pathlib import Path

ROOTS = (
    "/etc/nginx",
    "/usr/local/nginx/conf",
    "/usr/local/etc/nginx",
    "/opt/nginx/conf",
)
PASSES = (
    "proxy_pass",
    "fastcgi_pass",
    "grpc_pass",
    "uwsgi_pass",
    "scgi_pass",
    "memcached_pass",
)
ACTIONS = (
    "return",
    "rewrite",
    "try_files",
    "alias",
    "root",
    "index",
    "internal",
    "deny",
    "allow",
    "error_page",
)
MAX_BYTES = 4 * 1024 * 1024


def tokens(text):
    """Split structural directives, respecting comments, quotes, escapes and variables."""
    word = []
    fields = []
    quote = ""
    i = 0
    while i < len(text):
        c = text[i]
        i += 1
        if c == "\\" and i < len(text):
            if text[i] not in ("'", '"', "\\"):
                word.append(c)
            word.append(text[i])
            i += 1
        elif quote:
            if c == quote:
                quote = ""
            else:
                word.append(c)
        elif c in ("'", '"'):
            quote = c
        elif c == "#" and not word:
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
        elif c == "{" and word and word[-1] == "$":
            end = text.find("}", i)
            if end < 0:
                raise ValueError
            word.append("{" + text[i:end] + "}")
            i = end + 1
        elif c.isspace() or c in "{};":
            if word:
                fields.append("".join(word))
                word = []
            if c in "{};":
                yield fields, c
                fields = []
        else:
            word.append(c)
    if quote or fields or word:
        raise ValueError


def safe_target(raw):
    # No credentials, URI suffixes, query strings, directives or variable values.
    m = re.match(r"^(http|https|grpc|grpcs)://", raw)
    scheme = m[1] if m else ""
    if m:
        raw = raw[m.end() :]
    address = re.split(r"[?#]", raw, 1)[0]
    if address.startswith("unix:"):
        address = raw.split("?", 1)[0].split("#", 1)[0].split(":", 2)
        if len(address) >= 2 and re.fullmatch(r"/[A-Za-z0-9_./-]{1,220}", address[1]):
            return scheme, "unix:" + address[1]
        return scheme, ""
    host = address.split("/", 1)[0]
    if not re.fullmatch(r"(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9_.-]+)(?::\d{1,5})?", host):
        return scheme, ""
    return scheme, host


def probe(root, emit):
    """Expand only active config includes under the chosen Nginx root."""
    if Path(root).resolve() != Path(root).absolute():
        emit(["blocked"])
        return
    root = Path(root).resolve()
    seen = set()
    total = 0
    count = 0
    emitted = 0

    def send(kind, *values):
        nonlocal emitted
        if emitted >= 20000:
            raise OverflowError
        emitted += 1
        emit([kind, *values])

    def expand(pattern, depth):
        if pattern in ("mime.types", "/etc/nginx/mime.types"):
            return
        if "$" in pattern or ".." in Path(pattern).parts:
            send("blocked")
            return
        pattern = root / pattern
        try:
            parts = pattern.relative_to(root).parts
            if not parts or depth > 24 or len(parts) > 24:
                raise ValueError
            # Traverse one component at a time. A glob cannot cross a symlink boundary.
            paths = [root]
            for piece in parts:
                candidates = []
                wildcard = any(c in piece for c in "*?[")
                for directory in paths:
                    if wildcard:
                        if not directory.exists():
                            continue
                        with os.scandir(directory) as entries:
                            for i, entry in enumerate(entries):
                                if i > 4096:
                                    raise OverflowError
                                if entry.name.startswith(".") and not piece.startswith(
                                    "."
                                ):
                                    continue
                                if fnmatch.fnmatchcase(entry.name, piece):
                                    candidates.append(Path(entry.path))
                    else:
                        candidates.append(directory / piece)
                paths = []
                for candidate in sorted(candidates):
                    try:
                        resolved = candidate.resolve(strict=True)
                        resolved.relative_to(root)
                        if resolved.suffix.lower() in (
                            ".key",
                            ".pem",
                            ".crt",
                            ".p12",
                            ".pfx",
                            ".der",
                            ".env",
                        ) or resolved.name.startswith("."):
                            raise ValueError
                        paths.append(resolved)
                    except (RuntimeError, ValueError):
                        send("blocked")
                    except OSError:
                        send("restricted")
                if len(paths) > 512:
                    raise OverflowError
            for path in paths:
                read(path, depth)
        except (ValueError, RuntimeError):
            send("blocked")
        except OSError:
            send("restricted")

    def read(path, depth):
        nonlocal count, total
        if path in seen or not stat.S_ISREG(path.stat().st_mode):
            send("blocked")
            return
        if count >= 512:
            raise OverflowError
        count += 1
        seen.add(path)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as file:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    send("blocked")
                    return
                # Check the opened file too, in case a directory changed during expansion.
                if os.name == "posix" and os.readlink(
                    "/proc/self/fd/" + str(fd)
                ) != str(path):
                    send("blocked")
                    return
                data = file.read(MAX_BYTES - total + 1)
            total += len(data)
            if total > MAX_BYTES:
                raise OverflowError
            for fields, end in tokens(data.decode("utf8")):
                if end == "}":
                    send("end")
                    continue
                if not fields:
                    send("syntax")
                    continue
                kind = fields[0]
                value = fields[1] if len(fields) > 1 else ""
                if end == "{":
                    if kind in ("http", "stream", "mail", "server"):
                        send("open", kind)
                    elif kind == "upstream":
                        send("open", kind, value[:256])
                    elif kind == "location":
                        place = " ".join(fields[1:])
                        send("open", kind, place if len(place) <= 280 else "")
                    else:
                        send("open", "other")
                elif kind == "include":
                    expand(value, depth + 1)
                elif kind == "server_name":
                    names = [
                        n
                        for n in fields[1:65]
                        if re.fullmatch(r"[a-zA-Z0-9_.\-*]{1,253}", n)
                    ]
                    if len(names) != len(fields) - 1:
                        send("redacted")
                    send("names", names)
                elif kind == "listen":
                    if re.fullmatch(r"[A-Za-z0-9_.:\[\]*-]{1,255}", value):
                        send("listen", value)
                    elif value.startswith("unix:"):
                        send("listen", safe_target(value)[1])
                elif kind in PASSES or kind == "server":
                    send("destination", kind, *safe_target(value))
                elif kind in ACTIONS:
                    send("action", kind)
        except (OSError, ValueError, UnicodeError):
            send("restricted")
        finally:
            seen.remove(path)

    try:
        expand("nginx.conf", 0)
    except OverflowError:
        emit(["limit"])


def main():
    print("nginx-events-v1")
    for candidate in ROOTS:
        base = Path(candidate)
        if base.is_dir() and not os.access(base, os.R_OK | os.X_OK):
            print('["restricted"]')
            return
        if (base / "nginx.conf").is_file():
            probe(base, lambda event: print(json.dumps(event, ensure_ascii=True)))
            return
    if any(Path(p).is_dir() for p in ROOTS):
        print('["missing"]')
    else:
        print('["absent"]')


if __name__ == "__main__":
    main()
