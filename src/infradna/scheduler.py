"""Persistent, explicitly enabled snapshot schedules. All times are UTC epoch seconds."""

import json
import logging
import sqlite3
import sys
import threading
import time

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .jobs import Busy, ScanRequest
from .scan import DEFAULTS
from .store import database, profiles


class Schedule(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    profile: str = Field(pattern=r"^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}$")
    minutes: int = Field(ge=5, le=43200)
    collectors: list[str] = Field(default_factory=lambda: list(DEFAULTS))
    docker: bool = False
    first_run: int | None = Field(default=None, ge=1, le=253402300799)

    @model_validator(mode="after")
    def validate_scan(self):
        self.request()
        return self

    def request(self):
        # No path from a saved schedule to privileged_owners.
        return ScanRequest(
            profile=self.profile, collectors=self.collectors, docker=self.docker
        )


def target(name):
    if name == "local":
        if sys.platform != "linux":
            raise ValueError("Local scans require Linux.")
        return None
    return profiles()[name]


def schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS schedules(
        profile TEXT PRIMARY KEY, minutes INTEGER NOT NULL, collectors TEXT NOT NULL,
        docker INTEGER NOT NULL, enabled INTEGER NOT NULL, next_run INTEGER NOT NULL
    )""")


def schedules():
    with database() as db:
        schema(db)
        db.row_factory = sqlite3.Row
        return [
            dict(
                row,
                collectors=json.loads(row["collectors"]),
                docker=bool(row["docker"]),
                enabled=bool(row["enabled"]),
            )
            for row in db.execute("SELECT * FROM schedules ORDER BY next_run,profile")
        ]


def configure(plan, *, now=None):
    target(plan.profile)
    now = int(time.time()) if now is None else now
    due = plan.first_run or now + plan.minutes * 60
    if due <= now:
        raise ValueError("Choose a future time.")
    with database() as db:
        schema(db)
        db.execute(
            """INSERT INTO schedules VALUES(?,?,?,?,1,?)
            ON CONFLICT(profile) DO UPDATE SET
            minutes=excluded.minutes, collectors=excluded.collectors, docker=excluded.docker,
            enabled=1, next_run=excluded.next_run""",
            (plan.profile, plan.minutes, json.dumps(plan.collectors), plan.docker, due),
        )
    return due


def change_schedule(profile, action):
    with database() as db:
        schema(db)
        if action == "remove":
            result = db.execute("DELETE FROM schedules WHERE profile=?", (profile,))
        elif action == "pause":
            result = db.execute(
                "UPDATE schedules SET enabled=0 WHERE profile=?", (profile,)
            )
        elif action == "resume":
            result = db.execute(
                """UPDATE schedules SET enabled=1,
                next_run=CASE WHEN next_run<=? THEN ?+minutes*60 ELSE next_run END
                WHERE profile=?""",
                (int(time.time()), int(time.time()), profile),
            )
        else:
            raise ValueError("Unknown schedule action")
        if not result.rowcount:
            raise KeyError(profile)


def tick(queue, now=None):
    now = int(time.time()) if now is None else now
    for row in schedules():
        if not row["enabled"] or row["next_run"] > now:
            continue
        try:
            plan = Schedule(
                **{
                    field: row[field]
                    for field in ("profile", "minutes", "collectors", "docker")
                }
            )
            remote = target(plan.profile)
            period = plan.minutes * 60
            due = row["next_run"]
            following = due + ((now - due) // period + 1) * period

            # Both manual and scheduled scans share this admission lock and queue.
            # A conditional SQLite update selects just one runner across processes.
            with queue.lock:
                queue.check_capacity(plan.profile)
                with database() as db:
                    claimed = db.execute(
                        """UPDATE schedules SET next_run=?
                        WHERE profile=? AND enabled=1 AND next_run=? AND minutes=?
                        AND collectors=? AND docker=?""",
                        (
                            following,
                            plan.profile,
                            due,
                            plan.minutes,
                            json.dumps(plan.collectors),
                            plan.docker,
                        ),
                    )
                    if not claimed.rowcount:
                        continue
                queue.start(plan.request(), remote, scheduled=True)
        except Busy:
            continue
        except (ValueError, KeyError):
            # An invalid target must not stop unrelated schedules.
            from .activity import failure

            failure(row["profile"], True)
            change_schedule(row["profile"], "pause")


class Scheduler:
    def __init__(self, queue):
        self.queue = queue
        self.stop = threading.Event()
        self.thread = threading.Thread(
            target=self.run, name="snapshot-timer", daemon=True
        )
        self.error = False

    def run(self):
        while not self.stop.is_set():
            try:
                tick(self.queue)
                self.error = False
            except (sqlite3.Error, OSError, ValueError):
                if not self.error:
                    logging.getLogger(__name__).warning(
                        "Schedule storage unavailable. Retrying."
                    )
                self.error = True
            self.stop.wait(5)

    def close(self):
        self.stop.set()
        self.thread.join()
