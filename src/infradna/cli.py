import json
import os
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import typer

from .output import render
from .scan import COLLECTORS, DEFAULTS, AuthenticationError, collect
from .store import Profile, compare, database, get, history, profiles, register, save

app = typer.Typer(
    pretty_exceptions_enable=False,
    no_args_is_help=True,
    help="Inventory Linux servers, compare snapshots and prepare recovery drafts.",
)
hosts = typer.Typer(help="Manage SSH profiles on this computer.")
app.add_typer(hosts, name="host")


@hosts.command()
def add(
    name: str,
    host: str = typer.Option(),
    user: str = typer.Option(),
    key: Path | None = None,
    port: int = 22,
):
    """Register an SSH profile. Verify the server in known_hosts before scanning."""
    if name == "local" or (key and not key.is_file()):
        raise ValueError
    p = Profile(
        id=name,
        host=host,
        user=user,
        key=str(key.resolve()) if key else None,
        port=port,
    )
    register(p)
    typer.echo("Saved " + name)


@hosts.command("list")
def listing():
    """List saved SSH profiles without private key paths."""
    for p in profiles().values():
        typer.echo(f"{p.id}  {p.user}@{p.host}:{p.port}")


@app.command()
def scan(
    local: bool = False,
    profile: list[str] | None = typer.Option(None, "--profile"),
    collectors: str = ",".join(DEFAULTS),
    docker: bool = False,
    privileged_owners: bool = typer.Option(
        False,
        "--privileged-owners",
        help="For this SSH scan only, allow sudo -n /usr/bin/ss -H -lntup when process names are missing.",
    ),
    timeout: int = typer.Option(10, min=1, max=300),
    total: int = typer.Option(60, min=1, max=3600),
    parallel: int = typer.Option(1, min=1, max=4),
    json_output: bool = typer.Option(False, "--json"),
):
    """Capture a local Linux or remote SSH inventory. Docker access is opt-in."""
    selected = set(collectors.split(","))
    if docker:
        selected.add("docker")
    if privileged_owners and (local or "network" not in selected):
        raise typer.BadParameter(
            "--privileged-owners requires an SSH profile and the network collector."
        )
    if (
        local == bool(profile)
        or selected - set(COLLECTORS)
        or len(profile or []) != len(set(profile or []))
    ):
        raise typer.BadParameter(
            "Choose local or distinct profiles and valid collectors."
        )
    if local and sys.platform != "linux":
        raise typer.BadParameter("Local scans require Linux. Use --profile for SSH.")
    known = profiles()
    targets = [None] if local else [known[name] for name in profile]

    def one(target):
        name = target.id if target else "local"
        try:
            s = collect(
                target,
                selected,
                timeout,
                total,
                **({"privileged_owners": True} if privileged_owners else {}),
            )
        except AuthenticationError:
            typer.echo(
                f"{name}: SSH authentication or host-key verification failed.", err=True
            )
            return 3
        if "connection failed" in s.collector_status.values() and not s.assets:
            typer.echo(
                f"{name}: SSH connection failed. Check address, port and network route.",
                err=True,
            )
            return 1
        save(s)
        if json_output:
            typer.echo(s.model_dump_json())
        else:
            typer.echo(
                f"{name}  {s.snapshot_id}  {len(s.assets)} assets\n"
                + "\n".join(f"{k}: {v}" for k, v in s.collector_status.items())
            )
            for finding in s.findings:
                typer.echo(finding.summary, err=True)
        return 0 if set(s.collector_status.values()) == {"success"} else 4

    with ThreadPoolExecutor(max_workers=parallel) as pool:
        codes = list(pool.map(one, targets))
    for code in (3, 1, 4):
        if code in codes:
            raise typer.Exit(code)


@app.command()
def snapshots(profile: str | None = None):
    """List saved snapshots newest first, optionally filtered by profile."""
    typer.echo(json.dumps(history(profile), indent=2))


@app.command()
def delete(id: str):
    """Permanently remove one snapshot from local storage."""
    with database() as db:
        if not db.execute("DELETE FROM snapshots WHERE id=?", (id,)).rowcount:
            raise KeyError


@app.command()
def diff(before: str, after: str):
    """Compare two snapshots of the same host, older ID first."""
    typer.echo(json.dumps(compare(get(before), get(after)), indent=2))


@app.command()
def export(id: str, output: Path = typer.Option(), format: str = "json"):
    """Write json, markdown, mermaid, mermaid-full or compose to a new file."""
    text = render(get(id), format)
    with open(
        output, "x", encoding="utf8", opener=lambda p, f: os.open(p, f, 0o600)
    ) as file:
        file.write(text)
    typer.echo("Sensitive inventory. Review before sharing.", err=True)


@app.command()
def visualize(id: str, output: Path = typer.Option()):
    """Save the application map as a Mermaid diagram."""
    export(id, output, "mermaid")


@app.command()
def reconstruct(id: str, output: Path = typer.Option(), format: str = "compose"):
    """Prepare a Docker Compose draft for manual review without deploying it."""
    if format != "compose":
        raise ValueError
    export(id, output, format)


@app.command()
def dashboard(
    port: int = typer.Option(9090, min=1, max=65535),
    parallel: int = typer.Option(1, min=1, max=4),
    read_only: bool = False,
):
    """Start the dashboard on the loopback interface of this computer."""
    import uvicorn

    from .api import api

    api.state.workers = parallel
    if read_only:
        api.state.token = None
    url = f"http://127.0.0.1:{port}/"
    if api.state.token:
        url += "#session=" + api.state.token
    typer.echo("Open this private session link in your browser:\n" + url, err=True)
    uvicorn.run(api, host="127.0.0.1", port=port, access_log=False, proxy_headers=False)


def main():
    try:
        app()
    except AuthenticationError:
        typer.echo("SSH authentication or host-key verification failed.", err=True)
        sys.exit(3)
    except (KeyError, ValueError, sqlite3.IntegrityError, FileExistsError):
        typer.echo(
            "Check arguments, profile, snapshot IDs, storage limit and output path. Existing files are protected.",
            err=True,
        )
        sys.exit(2)
    except Exception:
        typer.echo("Operation failed. Check local storage and prerequisites.", err=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
