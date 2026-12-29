"""Single-process queue. Each worker owns one target and only executes collectors."""

import sqlite3
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

from pydantic import BaseModel, ConfigDict, Field, model_validator

from .activity import failure
from .scan import COLLECTORS, DEFAULTS, collect
from .store import save
from .transport import AuthenticationError, Cancelled


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    profile: str = Field(min_length=1, max_length=63)
    collectors: list[str] = Field(
        default_factory=lambda: list(DEFAULTS), min_length=1, max_length=6
    )
    docker: bool = False
    privileged_owners: bool = False
    timeout: int = Field(default=10, ge=1, le=60)
    total: int = Field(default=60, ge=1, le=300)

    @model_validator(mode="after")
    def check_collectors(self):
        if (
            len(set(self.collectors)) != len(self.collectors)
            or set(self.collectors) - set(COLLECTORS)
            or ("docker" in self.collectors) != self.docker
            or (
                self.privileged_owners
                and ("network" not in self.collectors or self.profile == "local")
            )
        ):
            raise ValueError("Unknown collector or missing authorization")
        return self


class Busy(Exception):
    pass


class Queue:
    def __init__(self, workers=1):
        self.pool = ThreadPoolExecutor(max_workers=workers)
        self.lock = threading.RLock()
        self.jobs = {}
        self.events = {}
        self.pending = {}

    def check_capacity(self, profile):
        if len(self.events) >= 8 or any(
            self.jobs[j]["profile"] == profile for j in self.events
        ):
            raise Busy

    def active(self):
        with self.lock:
            return [deepcopy(self.jobs[k]) for k in self.events]

    def start(self, request, profile, *, scheduled=False):
        with self.lock:
            self.check_capacity(request.profile)
            if len(self.jobs) >= 100:
                del self.jobs[next(j for j in self.jobs if j not in self.events)]
            key = uuid.uuid4().hex
            self.events[key] = threading.Event()
            self.jobs[key] = dict(
                id=key,
                profile=request.profile,
                scheduled=scheduled,
                status="queued",
                collectors={c: "waiting" for c in request.collectors},
                warnings=[],
                snapshot_id=None,
            )
            self.pending[key] = self.pool.submit(self.run, key, request, profile)
            return self.get(key)

    def get(self, key):
        with self.lock:
            return deepcopy(self.jobs[key])

    def cancel(self, key):
        with self.lock:
            if key in self.events:
                self.events[key].set()
                if key in self.pending and self.pending[key].cancel():
                    self.jobs[key].update(
                        status="cancelled", warnings=["Cancelled. No snapshot saved."]
                    )
                    del self.pending[key], self.events[key]
                else:
                    self.jobs[key]["status"] = "cancelling"
            return self.get(key)

    def shutdown(self):
        with self.lock:
            for event in self.events.values():
                event.set()
        self.pool.shutdown(wait=True)

    def run(self, key, request, profile):
        def progress(collector, status):
            with self.lock:
                self.jobs[key]["collectors"][collector] = status

        with self.lock:
            self.pending.pop(key, None)
            job = self.jobs[key]
            cancel = self.events[key]
            job["status"] = "running"
        try:
            s = collect(
                profile,
                request.collectors,
                request.timeout,
                request.total,
                cancel=cancel,
                progress=progress,
                **({"privileged_owners": True} if request.privileged_owners else {}),
            )
            with self.lock:
                if cancel.is_set():
                    raise Cancelled
                if not s.assets and "connection failed" in s.collector_status.values():
                    result = dict(
                        status="failed",
                        warnings=[
                            "SSH connection failed. Check the address, port and network route."
                        ],
                    )
                else:
                    save(s, scheduled=job["scheduled"])
                    result = dict(
                        status="completed"
                        if all(v == "success" for v in s.collector_status.values())
                        else "partial",
                        snapshot_id=s.snapshot_id,
                        warnings=[f.summary for f in s.findings],
                    )
                if result["status"] == "failed":
                    self.record_failure(job)
                job.update(result)
                del self.events[key]
                return
        except Cancelled:
            reason = "Cancelled. No snapshot saved."
        except AuthenticationError:
            reason = "SSH public-key authentication or host-key verification failed. Verify known_hosts and the SSH agent."
        except Exception:
            reason = "Scan could not finish. Check prerequisites, storage and snapshot limit."
        with self.lock:
            if not cancel.is_set():
                self.record_failure(job)
            job.update(
                status="cancelled" if cancel.is_set() else "failed", warnings=[reason]
            )
            del self.events[key]

    @staticmethod
    def record_failure(job):
        try:
            failure(job["profile"], job["scheduled"])
        except (sqlite3.Error, ValueError, OSError):
            # Still release the queue slot if the archive itself is unavailable.
            pass
