"""Check a Git checkout and its build outputs without printing sensitive content."""

import json
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

# Match complete, recognizable secrets, never variable names or redaction fixtures.
CREDENTIAL = re.compile(
    rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
    rb"|(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    rb"|\b(?:gh[pousr]_|github_pat_|pypi-)[A-Za-z0-9_-]{32,}"
    rb"|#session=[a-zA-Z0-9_-]{32,}"
)


def check_content(name, data):
    if CREDENTIAL.search(data):
        raise SystemExit(f"Possible credential in {name}. Review locally.")
    if name.lower().endswith(".json"):
        try:
            parsed = json.loads(data)
        except (ValueError, UnicodeError):
            return
        if (
            isinstance(parsed, dict)
            and {"snapshot_id", "assets", "relationships"} <= parsed.keys()
        ):
            raise SystemExit(
                f"Inventory export in {name}. Keep it outside the release."
            )


def check_checkout():
    def files(*args):
        result = subprocess.check_output(["git", "ls-files", "-z", *args])
        return set(result.decode().split("\0")) - {""}

    if files("--cached", "--ignored", "--exclude-standard"):
        raise SystemExit(
            "Ignored files are tracked. Inspect git ls-files -ci --exclude-standard locally."
        )
    tracked = files()
    for name in sorted(tracked):
        file = Path(name)
        if file.is_symlink():
            raise SystemExit(f"Unexpected symlink: {name}")
        check_content(name, file.read_bytes())
    return tracked


def check_build(directory, tracked):
    wheels = list(directory.glob("*.whl"))
    sources = list(directory.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sources) != 1:
        raise SystemExit(
            "Expected one wheel and one source archive in a clean build directory."
        )
    generated = {"PKG-INFO", "setup.cfg"} | {
        "src/infradna.egg-info/" + name
        for name in (
            "PKG-INFO",
            "SOURCES.txt",
            "dependency_links.txt",
            "entry_points.txt",
            "requires.txt",
            "top_level.txt",
        )
    }
    with tarfile.open(sources[0]) as source:
        prefix = sources[0].name.removesuffix(".tar.gz") + "/"
        for entry in source:
            if entry.isdir():
                continue
            name = entry.name.removeprefix(prefix)
            if (
                not entry.isfile()
                or not entry.name.startswith(prefix)
                or name not in tracked | generated
            ):
                raise SystemExit(f"Unexpected source archive entry: {entry.name}")
            check_content(name, source.extractfile(entry).read())
    with zipfile.ZipFile(wheels[0]) as wheel:
        info = wheels[0].name.split("-py")[0] + ".dist-info/"
        metadata = {
            info + name
            for name in (
                "METADATA",
                "WHEEL",
                "entry_points.txt",
                "top_level.txt",
                "RECORD",
                "licenses/LICENSE",
                "licenses/THIRD_PARTY_NOTICES.md",
            )
        }
        for name in wheel.namelist():
            if name not in metadata and not (
                name.startswith("infradna/") and "src/" + name in tracked
            ):
                raise SystemExit(f"Unexpected wheel entry: {name}")
            check_content(name, wheel.read(name))


if __name__ == "__main__":
    paths = check_checkout()
    check_build(Path(sys.argv[1] if len(sys.argv) > 1 else "dist"), paths)
    print(
        "Checked tracked paths, credential patterns, inventory exports and both distributions."
    )
