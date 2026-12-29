import secrets
import sqlite3
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse

from .activity import activity, mark_seen
from .connect import Connection, SetupError, connect, pick
from .jobs import Busy, Queue, ScanRequest
from .output import render
from .scheduler import (
    Schedule,
    Scheduler,
    change_schedule,
    configure,
    schedules,
    target,
)
from .store import Profile, compare, get, history, profiles, register
from .topology import application_ids


@asynccontextmanager
async def lifespan(app):
    app.state.queue = Queue(app.state.workers)
    timer = None if app.state.read_only else Scheduler(app.state.queue)
    app.state.timer = timer
    if timer:
        timer.thread.start()
    try:
        yield
    finally:
        if timer:
            timer.close()
        app.state.queue.shutdown()


api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
api.state.workers = 1
api.state.read_only = False
api.state.token = secrets.token_urlsafe(32)


@api.middleware("http")
async def guard(request, call_next):
    def error(code, message=None):
        default = {
            400: "Check request fields and select snapshots from the same host.",
            403: "Use the session link printed by the dashboard command.",
            404: "Unknown profile, snapshot or job.",
            409: "Profile already exists or a scan is already active.",
            422: "Check your fields and collector selection.",
        }
        return JSONResponse(
            dict(
                code=code,
                message=message or default.get(code, "Request rejected"),
                request_id=uuid4().hex,
            ),
            status_code=code,
            headers={"Cache-Control": "no-store"},
        )

    host = request.headers.get("host", "")
    origin = request.headers.get("origin")
    port = (request.scope.get("server") or (None, None))[1]
    allowed = {"127.0.0.1", "localhost"}
    if port and port != 80:
        allowed = {f"{name}:{port}" for name in allowed}
    if (
        host not in allowed
        or request.headers.get("sec-fetch-site") == "cross-site"
        or (origin and origin != "http://" + host)
    ):
        return error(403)
    if request.url.path not in ("/", "/app.js", "/app.css"):
        if not api.state.token or not secrets.compare_digest(
            request.headers.get("x-infradna-token", "").encode(),
            api.state.token.encode(),
        ):
            return error(403)
    if request.method not in ("GET", "HEAD"):
        if not origin or api.state.read_only:
            return error(403)
        size = request.headers.get("content-length", "0")
        if (
            not size.isdecimal()
            or len(size) > 5
            or int(size) > 4096
            or request.headers.get("transfer-encoding")
        ):
            return error(413)
        if (
            request.method == "POST"
            and request.headers.get("content-type", "").split(";")[0]
            != "application/json"
        ):
            return error(415)
    try:
        r = await call_next(request)
    except SetupError as exc:
        return error(400, str(exc))
    except KeyError:
        return error(404)
    except ValueError:
        return error(400)
    except (sqlite3.IntegrityError, Busy):
        return error(409)
    except Exception:
        return error(500)
    if r.status_code >= 400:
        return error(r.status_code)
    r.headers["Cache-Control"] = "no-store"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    r.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'self'"
    )
    return r


@api.get("/app.css")
def css():
    return FileResponse(Path(__file__).with_name("app.css"), media_type="text/css")


@api.get("/api/v1/session")
def session():
    return {"local": sys.platform == "linux", "read_only": api.state.read_only}


@api.get("/api/v1/fleet")
def fleet():
    timer = api.state.timer
    return dict(
        **activity(),
        schedules=schedules(),
        jobs=api.state.queue.active(),
        scheduler="off"
        if not timer
        else "error"
        if timer.error or not timer.thread.is_alive()
        else "on",
    )


@api.get("/api/v1/schedules")
def list_schedules():
    return schedules()


@api.post("/api/v1/schedules")
def set_schedule(plan: Schedule):
    return {"next_run": configure(plan)}


@api.post("/api/v1/schedules/{profile}/{action}")
def update_schedule(profile: str, action: str):
    change_schedule(profile, action)
    return {"profile": profile, "action": action}


@api.get("/api/v1/alerts")
def alerts():
    return activity()["alerts"]


@api.post("/api/v1/alerts/{seq}/read")
def read_alert(seq: int, through: bool = False):
    if not 0 < seq < 2**63:
        raise ValueError
    mark_seen(seq, single=not through)
    return {"read": seq}


@api.post("/api/v1/hosts", status_code=201)
def add_host(p: Profile):
    if p.key is not None or p.server_key is not None:
        raise ValueError
    register(p)
    return {"id": p.id}


@api.post("/api/v1/key-selection")
def choose_local_key():
    return pick()


@api.post("/api/v1/connections")
def verify_connection(form: Connection):
    return connect(form)


@api.post("/api/v1/scans", status_code=202)
def start(spec: ScanRequest):
    return api.state.queue.start(spec, target(spec.profile))


@api.get("/api/v1/scans/{id}")
def job(id: str):
    return api.state.queue.get(id)


@api.delete("/api/v1/scans/{id}")
def cancel(id: str):
    return api.state.queue.cancel(id)


@api.get("/")
def home():
    return FileResponse(Path(__file__).with_name("index.html"))


@api.get("/app.js")
def script():
    return FileResponse(
        Path(__file__).with_name("app.js"), media_type="text/javascript"
    )


@api.get("/api/v1/hosts")
def hosts():
    return [p.model_dump(exclude={"key", "server_key"}) for p in profiles().values()]


@api.get("/api/v1/snapshots")
def snapshots():
    return history()


@api.get("/api/v1/snapshots/{id}")
def snapshot(id: str):
    s = get(id)
    return dict(**s.model_dump(), application_ids=application_ids(s))


@api.get("/api/v1/snapshots/{id}/graph")
def graph(id: str):
    s = get(id)
    return dict(
        nodes=s.assets, edges=s.relationships, application_ids=application_ids(s)
    )


@api.get("/api/v1/diff")
def diff(to: str, source: str = Query(alias="from")):
    return compare(get(source), get(to))


@api.get("/api/v1/snapshots/{id}/export")
def export(id: str, format: str = "json"):
    ext = {
        "json": "json",
        "markdown": "md",
        "compose": "draft.yml",
        "mermaid": "mmd",
        "mermaid-full": "full.mmd",
    }[format]
    s = get(id)
    return PlainTextResponse(
        render(s, format),
        headers={
            "Content-Disposition": f'attachment; filename="{s.snapshot_id}.{ext}"'
        },
    )
