"""The HTTP API and the feeds."""
import asyncio
import contextlib
import logging
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field, field_validator

from . import __version__, render, worker
from .store import Store, utcnow

log = logging.getLogger("feedhub")
COOKIE = "feedhub_token"
Priority = Literal["p1", "p2", "p3", "p4"]
SAFE = r"^[A-Za-z0-9][A-Za-z0-9._@:/|+=-]*$"


class ItemIn(BaseModel):
    key: str = Field(min_length=1, max_length=200)
    title: str = Field(min_length=1, max_length=300)
    summary: str = Field("", max_length=20000)
    priority: Priority = "p3"
    status: Literal["open", "done"] = "open"
    host: str = Field("", max_length=100)
    link: str = Field("", max_length=1000)
    action: str = Field("", max_length=2000)

    @field_validator("link")
    @classmethod
    def http_only(cls, v):
        if v and not v.startswith(("https://", "http://")):
            raise ValueError("link must be an http(s) URL")
        return v


class Batch(BaseModel):
    channel: str = Field(max_length=40)
    site: str = Field("", max_length=40)
    items: list[ItemIn] = Field(max_length=5000)


class SyncIn(Batch):
    source: str | None = Field(None, max_length=40)


class RunIn(BaseModel):
    unit: str = Field(min_length=1, max_length=200, pattern=SAFE)
    site: str = Field("", max_length=40)
    host: str = Field("", max_length=100)
    result: str = Field(min_length=1, max_length=40)
    exit_status: str | int | None = None
    started: str | None = Field(None, max_length=40)
    finished: str | None = Field(None, max_length=40)
    log_tail: str = Field("", max_length=8000)
    action: str = Field("", max_length=2000)
    priority: Priority | None = None


def create_app(cfg, store=None, background=True):
    store = store or Store(cfg.database)

    @contextlib.asynccontextmanager
    async def lifespan(app):
        task = None
        if background:
            async def loop():
                while True:
                    try:
                        await asyncio.to_thread(worker.tick, store, cfg)
                    except Exception:  # never let the loop die
                        log.exception("tick failed")
                    await asyncio.sleep(cfg.tick)
            task = asyncio.create_task(loop())
        yield
        if task:
            task.cancel()

    app = FastAPI(title="feedhub", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None,
                  openapi_url=None)
    app.state.store = store
    app.state.cfg = cfg

    def token(request: Request):
        presented = None
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            presented = auth[7:].strip()
        presented = presented or request.query_params.get("token") or request.cookies.get(COOKIE)
        t = cfg.token(presented)
        if t is None:
            raise HTTPException(401, "a valid token is needed", headers={"WWW-Authenticate": "Bearer"})
        return t

    Auth = Annotated[object, Depends(token)]

    def check(name, t, mode):
        if name not in cfg.channels:
            raise HTTPException(404, f"no channel {name!r}")
        if not t.can(mode, name):
            raise HTTPException(403, f"this token cannot {mode} {name!r}")
        return cfg.channels[name]

    def readable(t):
        return [c for c in cfg.channels.values() if t.can("read", c.name)]

    def remember(request, response, t):
        """A token given as ?token= on a page becomes a cookie, so links on the page work without it."""
        if request.query_params.get("token"):
            response.set_cookie(COOKIE, request.query_params["token"], httponly=True, samesite="lax",
                                secure=cfg.base_url.startswith("https://"), max_age=90 * 86400)
        return response

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "version": __version__, "collectors": worker.status(store, cfg)}

    @app.post("/v1/items")
    def post_items(body: Batch, t: Auth):
        check(body.channel, t, "write")
        counts = store.upsert(body.channel, body.site, t.name, [i.model_dump() for i in body.items])
        return {"counts": counts}

    @app.post("/v1/sync")
    def post_sync(body: SyncIn, t: Auth):
        check(body.channel, t, "write")
        if len({i.key for i in body.items}) != len(body.items):
            raise HTTPException(422, "keys must be unique within a sync")
        counts = store.sync(body.channel, body.site, body.source or t.name, [i.model_dump() for i in body.items])
        return {"counts": counts}

    @app.post("/v1/runs")
    def post_run(body: RunIn, t: Auth):
        check(cfg.runs_channel, t, "write")
        counts = worker.record_run(store, cfg, body.site, body.model_dump())
        return {"counts": counts}

    @app.get("/v1/items")
    def get_items(t: Auth, channel: str | None = None, site: str | None = None,
                  status: Literal["open", "done"] | None = None, priority: Priority | None = None):
        names = [channel] if channel else [c.name for c in readable(t)]
        for n in names:
            check(n, t, "read")
        return render.as_json(store.items(names, site=site, status=status, max_priority=priority))

    @app.get("/v1/runs")
    def get_runs(t: Auth, site: str | None = None):
        check(cfg.runs_channel, t, "read")
        return store.runs(site)

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, t: Auth):
        return remember(request, HTMLResponse(render.index_html(readable(t), store.counts())), t)

    @app.get("/c/{name}")
    def feed(name: str, request: Request, t: Auth, site: str | None = None,
             status: Literal["open", "done"] | None = None, priority: Priority | None = None):
        base, _, ext = name.partition(".")
        ch = check(base, t, "read")
        now = utcnow()
        if ext == "json":
            return JSONResponse(render.as_json(store.items([base], site=site, status=status, max_priority=priority)))
        items = store.channel_items(base, ch.retention_days, now, site=site, status=status, max_priority=priority)
        if ext == "atom":
            return Response(render.atom(cfg.base_url, ch, items, now), media_type="application/atom+xml")
        if ext == "rss":
            return Response(render.rss(cfg.base_url, ch, items, now), media_type="application/rss+xml")
        if ext:
            raise HTTPException(404, "use .atom, .rss or .json")
        runs = store.runs(site) if base == cfg.runs_channel else None
        return remember(request, HTMLResponse(render.channel_html(ch, items, readable(t), runs, cfg.timezone)), t)

    return app
