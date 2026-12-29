"""Local-only change ledger. No raw observations, server addresses or credentials."""

import sqlite3
import time
from collections import Counter

from .store import Snapshot, compare, database
from .topology import enrich


def schema(db):
    db.execute("""
        CREATE TABLE IF NOT EXISTS activity(
            seq INTEGER PRIMARY KEY AUTOINCREMENT, profile TEXT NOT NULL,
            created INTEGER NOT NULL, snapshot TEXT UNIQUE, baseline TEXT,
            kind TEXT NOT NULL, added INTEGER NOT NULL DEFAULT 0,
            removed INTEGER NOT NULL DEFAULT 0, changed INTEGER NOT NULL DEFAULT 0,
            uncertain INTEGER NOT NULL DEFAULT 0, seen INTEGER NOT NULL DEFAULT 0,
            scheduled INTEGER NOT NULL DEFAULT 0)
    """)
    db.execute("CREATE INDEX IF NOT EXISTS snapshots_host ON snapshots(host)")
    db.execute("""
        CREATE TRIGGER IF NOT EXISTS delete_activity AFTER DELETE ON snapshots BEGIN
            DELETE FROM activity WHERE snapshot=old.id;
            UPDATE activity SET baseline=NULL WHERE baseline=old.id;
        END
    """)


def record(db, s, scheduled):
    schema(db)
    # Compare like-for-like scans only. Changing collector selection isn't drift.
    prior = db.execute(
        """SELECT id,data FROM snapshots WHERE host=? AND id<>?
           AND (SELECT group_concat(key, ',') FROM (
               SELECT key FROM json_each(snapshots.data, '$.collector_status') ORDER BY key
           ))=? ORDER BY rowid DESC LIMIT 1""",
        (s.host_id, s.snapshot_id, ",".join(sorted(s.collector_status))),
    ).fetchone()
    counts = Counter()
    kind = "baseline"
    if prior:
        before = enrich(Snapshot.model_validate_json(prior[1]))
        updates = compare(before, enrich(s.model_copy(deep=True)))
        counts.update(c["operation"] for c in updates)
        # A repeatedly inaccessible collector must not create endless alerts.
        if counts["added"] + counts["removed"] + counts["changed"]:
            kind = "changes"
        elif before.collector_status != s.collector_status:
            kind = "coverage"
        else:
            kind = "unchanged"
    db.execute(
        """INSERT INTO activity(profile,created,snapshot,baseline,kind,added,removed,
           changed,uncertain,seen,scheduled) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (
            s.host_id,
            int(time.time()),
            s.snapshot_id,
            prior[0] if prior else None,
            kind,
            counts["added"],
            counts["removed"],
            counts["changed"],
            counts["unknown"],
            kind in {"baseline", "unchanged"},
            scheduled,
        ),
    )


def failure(profile, scheduled):
    with database() as db:
        db.execute("BEGIN IMMEDIATE")
        schema(db)
        last = db.execute(
            "SELECT kind,seen FROM activity WHERE profile=? ORDER BY seq DESC LIMIT 1",
            (profile,),
        ).fetchone()
        if last == ("failed", 0):
            return
        db.execute(
            "INSERT INTO activity(profile, created, kind, scheduled) VALUES (?, ?, 'failed', ?)",
            (profile, int(time.time()), scheduled),
        )
        db.execute("""DELETE FROM activity WHERE kind='failed' AND seq NOT IN
                   (SELECT seq FROM activity WHERE kind='failed' ORDER BY seq DESC LIMIT 200)""")


def activity():
    with database() as db:
        schema(db)
        db.row_factory = sqlite3.Row
        revision = list(
            db.execute(
                "SELECT (SELECT count(*) FROM snapshots), (SELECT count(*) FROM profiles)"
            ).fetchone()
        )
        rows = [
            dict(row) for row in db.execute("SELECT * FROM activity ORDER BY seq DESC")
        ]
    latest = {}
    for row in rows:
        latest.setdefault(row["profile"], row)
    alerts = [r for r in rows if r["kind"] in {"changes", "coverage", "failed"}]
    return dict(latest=latest, alerts=alerts, revision=revision)


def mark_seen(through: int, *, single=False):
    # Bound bulk acknowledgement to the newest entry the operator actually saw.
    with database() as db:
        schema(db)
        if single:
            db.execute("UPDATE activity SET seen=1 WHERE seq=?", (through,))
        else:
            db.execute("UPDATE activity SET seen=1 WHERE seq<=?", (through,))
