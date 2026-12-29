import ipaddress
import json
import os
import sqlite3
import uuid
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Profile(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    @field_validator("host")
    @classmethod
    def valid_host(cls, value):
        if ":" in value or all(c in "0123456789." for c in value):
            ipaddress.ip_address(value)
        elif any(
            not part or len(part) > 63 or part.startswith("-") or part.endswith("-")
            for part in value.rstrip(".").split(".")
        ):
            raise ValueError("Invalid hostname")
        return value

    id: str = Field(pattern=r"^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}$")
    host: str = Field(pattern=r"^[a-zA-Z0-9:][a-zA-Z0-9:.-]{0,252}$")
    user: str = Field(pattern=r"^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$")
    port: int = Field(default=22, ge=1, le=65535)
    key: str | None = None
    server_key: str | None = Field(
        default=None, pattern=r"^ssh-ed25519 [A-Za-z0-9+/]{68}$"
    )


# Only fields deliberately selected by the collectors may cross the storage boundary.
ATTRIBUTES = {
    "host": {"os", "kernel"},
    "resources": {"cpu_count", "memory_kib"},
    "filesystem": {"bytes"},
    "interface": {"addresses"},
    "socket": {"port", "processes", "owner_sources", "service_units", "partial_owners"},
    "service": {"state", "substate"},
    "container": {
        "image",
        "image_id",
        "restart",
        "restart_retries",
        "ports",
        "configured_ports",
        "networks",
        "mounts",
        "environment_keys",
        "state",
        "digest",
    },
    "network": {"driver"},
    "volume": {"driver"},
    "image": {"digests"},
    "binding": set(),
    "proxy": {
        "server_name",
        "location",
        "directives",
        "listen",
        "context",
        "unresolved",
    },
    "upstream": set(),
}


class Asset(BaseModel):
    type: str
    name: str
    collector: str
    attributes: dict


class Edge(BaseModel):
    source_id: str
    target_id: str
    kind: str
    confidence: Literal["observed", "configured", "inferred"]
    evidence: str
    collector: str


class Finding(BaseModel):
    severity: Literal["info", "warning"]
    category: str
    summary: str
    evidence_reference: str


class Snapshot(BaseModel):
    findings: list[Finding] = []
    observations: dict[str, int] = {}

    @model_validator(mode="after")
    def validate_graph(self):
        if any(
            not key.startswith(self.host_id + ":" + a.type + ":")
            or a.collector not in self.collector_status
            or a.type not in ATTRIBUTES
            or not a.attributes.keys() <= ATTRIBUTES[a.type]
            for key, a in self.assets.items()
        ):
            raise ValueError("Invalid asset")
        for edge in self.relationships:
            if (
                edge.source_id not in self.assets
                or edge.target_id not in self.assets
                or edge.collector not in self.collector_status
            ):
                raise ValueError("Invalid relationship")
        return self

    schema_version: Literal[1] = 1
    snapshot_id: str = Field(
        default_factory=lambda: uuid.uuid4().hex, pattern="^[0-9a-f]{32}$"
    )
    captured_at_utc: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    host_id: str = Field(pattern=r"^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}$")
    collector_status: dict[str, str] = {}
    assets: dict[str, Asset] = {}
    relationships: list[Edge] = []


@contextmanager
def database():
    path = Path(os.getenv("INFRADNA_HOME", Path.home() / ".infradna"))
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = path / "inventory.db"
    if file.is_symlink():
        raise ValueError("Invalid database path")
    os.close(os.open(file, os.O_CREAT | os.O_RDWR, 0o600))
    if os.name == "posix":
        file.chmod(0o600)
    with closing(sqlite3.connect(file)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS profiles(id TEXT PRIMARY KEY,data TEXT)")
        db.execute(
            "CREATE TABLE IF NOT EXISTS snapshots(id TEXT PRIMARY KEY,host TEXT,data TEXT)"
        )
        yield db


def profiles():
    with database() as db:
        return {
            k: Profile.model_validate_json(v)
            for k, v in db.execute("SELECT * FROM profiles")
        }


def register(p):
    if p.id == "local":
        raise ValueError("Reserved profile")
    with database() as db:
        db.execute("INSERT INTO profiles VALUES(?,?)", (p.id, p.model_dump_json()))


def replace_credentials(old, new):
    if (old.id, old.host, old.port, old.user) != (
        new.id,
        new.host,
        new.port,
        new.user,
    ) or (old.server_key and new.server_key != old.server_key):
        raise ValueError("Cannot change an existing target")
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT data FROM profiles WHERE id=?", (old.id,)).fetchone()
        if not row or Profile.model_validate_json(row[0]) != old:
            raise sqlite3.IntegrityError
        db.execute(
            "UPDATE profiles SET data=? WHERE id=?", (new.model_dump_json(), old.id)
        )


def save(s, *, scheduled=False):
    from .activity import record

    s = Snapshot.model_validate(s)
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT count(*) FROM snapshots").fetchone()[0] >= int(
            os.getenv("INFRADNA_LIMIT", "1000")
        ):
            raise ValueError("Snapshot limit reached")
        db.execute(
            "INSERT INTO snapshots VALUES(?,?,?)",
            (s.snapshot_id, s.host_id, s.model_dump_json()),
        )
        record(db, s, scheduled)


def get(id):
    with database() as db:
        row = db.execute("SELECT data FROM snapshots WHERE id=?", (id,)).fetchone()
        if not row:
            raise KeyError(id)
        from .topology import enrich

        return enrich(Snapshot.model_validate_json(row[0]))


def history(profile=None):
    with database() as db:
        return [
            json.loads(v)
            for (v,) in db.execute(
                "SELECT json_remove(data,'$.assets','$.relationships','$.observations','$.findings') FROM snapshots WHERE ? IS NULL OR host=? ORDER BY rowid DESC",
                (profile, profile),
            )
        ]


def compare(a, b):
    if a.host_id != b.host_id:
        raise ValueError("Different hosts")

    def index(s):
        items = {
            k: ({v.collector}, dict(v.attributes, name=v.name))
            for k, v in s.assets.items()
        }
        for e in s.relationships:
            items[f"{e.source_id} {e.kind} {e.target_id}"] = (
                {
                    e.collector,
                    s.assets[e.source_id].collector,
                    s.assets[e.target_id].collector,
                },
                e.model_dump(),
            )
        return items

    left, right = index(a), index(b)
    changes = []

    def record(k, op, field="", before=None, after=None):
        changes.append(
            dict(asset_id=k, operation=op, field_path=field, before=before, after=after)
        )

    for c in sorted(a.collector_status.keys() | b.collector_status.keys()):
        if any(s.collector_status.get(c) != "success" for s in (a, b)):
            record(
                c,
                "unknown",
                "coverage",
                a.collector_status.get(c),
                b.collector_status.get(c),
            )
    for k in sorted(left.keys() | right.keys()):
        c = (left.get(k) or right[k])[0]
        x = left.get(k, (None, None))[1]
        y = right.get(k, (None, None))[1]
        if x is None or y is None:
            ok = all(
                s.collector_status.get(dep) == "success" for s in (a, b) for dep in c
            )
            record(
                k, ("added" if x is None else "removed") if ok else "unknown", "", x, y
            )
        else:
            for f in sorted(x.keys() | y.keys()):
                if x.get(f) != y.get(f):
                    uncertain = any(
                        s.collector_status.get(dep) != "success"
                        for s in (a, b)
                        for dep in c
                    ) and (not x.get(f) or not y.get(f))
                    record(
                        k, "unknown" if uncertain else "changed", f, x.get(f), y.get(f)
                    )
    return changes
