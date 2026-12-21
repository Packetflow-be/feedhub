"""The HTTP API: the mirror lane (read), the events lane (write by sources, read by NetBox), an index page."""
import asyncio
import contextlib
import gzip
import logging
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field, field_validator

from . import __version__, render, worker
from .config import ConfigError, seconds
from .mirror import FetchError, Mirror, Miss, NotAllowed, TooMany
from .store import Store, iso, utcnow

log = logging.getLogger("feedhub")
COOKIE = "feedhub_token"
Priority = Literal["p1", "p2", "p3", "p4"]
SAFE = r"^[A-Za-z0-9][A-Za-z0-9._@:/|+=-]*$"
SITE = r"^[A-Za-z0-9._-]*$"


class BodyLimit:
    """Refuse request bodies over a size before anything reads them (413)."""

    def __init__(self, app, limit):
        self.app = app
        self.limit = limit

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in ("POST", "PUT", "PATCH"):
            return await self.app(scope, receive, send)
        length = dict(scope["headers"]).get(b"content-length")
        if length is not None and (not length.isdigit() or int(length) > self.limit):
            return await self._refuse(send)
        seen = 0

        async def limited():
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > self.limit:
                raise HTTPException(413, "request too large")
            return message
        try:
            return await self.app(scope, limited, send)
        except HTTPException:
            return await self._refuse(send)

    @staticmethod
    async def _refuse(send):
        await send({"type": "http.response.start", "status": 413,
                    "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b'{"detail": "request too large"}'})


# Mirror answers are someone else's content on our origin: never let a browser run it here
MIRROR_HEADERS = {"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox; default-src 'none'",
                  "Cache-Control": "no-cache"}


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
    channel: str = Field(min_length=1, max_length=40, pattern=r"^[a-z0-9][a-z0-9_-]*$")
    site: str = Field("", max_length=40, pattern=SITE)
    items: list[ItemIn] = Field(max_length=5000)


class SyncIn(Batch):
    source: str | None = Field(None, max_length=40)


class Failure(BaseModel):
    host: str = Field("", max_length=100)
    task: str = Field("", max_length=300)
    msg: str = Field("", max_length=4000)


class RunIn(BaseModel):
    unit: str = Field(min_length=1, max_length=200, pattern=SAFE)
    site: str = Field("", max_length=40, pattern=SITE)
    host: str = Field("", max_length=100)
    result: str = Field(min_length=1, max_length=40)
    exit_status: str | int | None = None
    started: str | None = Field(None, max_length=40)
    finished: str | None = Field(None, max_length=40)
    log_tail: str = Field("", max_length=8000)
    log: str | None = None  # the whole output: kept here (log_keep_days), NetBox gets a link
    action: str = Field("", max_length=2000)
    priority: Priority | None = None
    link: str = Field("", max_length=1000)
    every: str | int | None = None  # how often it runs (15m, 1d): NetBox opens <unit>/missed when it goes quiet
    kind: Literal["", "systemd", "cron", "ansible", "script"] = ""
    hosts: dict[str, dict[str, int]] | None = Field(None, max_length=5000)  # Ansible: per host ok/changed/failed…
    failures: list[Failure] = Field(default_factory=list, max_length=500)

    @field_validator("link")
    @classmethod
    def http_only(cls, v):
        if v and not v.startswith(("https://", "http://")):
            raise ValueError("link must be an http(s) URL")
        return v


def create_app(cfg, store=None, background=True, opener=None):
    store = store or Store(cfg.database)
    mirror = Mirror(cfg, store, opener) if cfg.mirror.enabled else None

    @contextlib.asynccontextmanager
    async def lifespan(app):
        task = None
        if background:
            async def loop():
                while True:
                    try:
                        await asyncio.to_thread(worker.tick, store, cfg, mirror)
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
    app.state.mirror = mirror
    app.add_middleware(BodyLimit, limit=cfg.events.max_body_bytes)

    def presented(request):
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return request.query_params.get("token") or request.cookies.get(COOKIE)

    def optional_token(request: Request):
        return cfg.token(presented(request))

    def token(request: Request):
        t = cfg.token(presented(request))
        if t is None:
            raise HTTPException(401, "a valid token is needed", headers={"WWW-Authenticate": "Bearer"})
        return t

    Auth = Annotated[object, Depends(token)]
    MaybeAuth = Annotated[object, Depends(optional_token)]

    def need(t, mode, scope, site=None):
        lane = cfg.mirror if scope == "mirror" else cfg.events
        if not lane.enabled:
            raise HTTPException(404, f"the {scope} lane is off here")
        if scope == "mirror" and mode == "read" and cfg.mirror.public:
            return
        if t is None:
            raise HTTPException(401, "a valid token is needed", headers={"WWW-Authenticate": "Bearer"})
        if not t.can(mode, scope):
            raise HTTPException(403, f"this token cannot {mode} {scope}")
        if site is not None and not t.site_ok(site):
            raise HTTPException(403, f"this token is not for site {site!r}")

    def remember(request, response):
        """A token given as ?token= on a page becomes a cookie, so links on the page work without it."""
        if request.query_params.get("token"):
            response.set_cookie(COOKIE, request.query_params["token"], httponly=True, samesite="lax",
                                secure=cfg.base_url.startswith("https://"), max_age=90 * 86400)
        return response

    @app.get("/healthz")
    def healthz():
        out = {"status": "ok", "version": __version__,
               "mirror": {"enabled": cfg.mirror.enabled, "offline": cfg.mirror.offline,
                          "upstream": bool(cfg.mirror.upstream)},
               "events": {"enabled": cfg.events.enabled}}
        if mirror:
            out["mirror"]["sources"] = {k: {"fetched_at": v["fetched_at"], "error": v["error"]}
                                        for k, v in mirror.status().items()}
        return out

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, t: MaybeAuth):
        if t is None and not (cfg.mirror.enabled and cfg.mirror.public):
            raise HTTPException(401, "a valid token is needed", headers={"WWW-Authenticate": "Bearer"})
        events = None
        if cfg.events.enabled and t is not None and t.can("read", "events"):
            events = worker.events_summary(store, cfg, t)
        sources = mirror.status() if mirror else {}
        page = render.index_html(cfg, sources, store.object_stats() if mirror else {}, store.queue_length(),
                                 store.get_meta("epss:date", ""), events)
        return remember(request, HTMLResponse(page))

    # --- mirror lane --------------------------------------------------------------------------

    @app.get("/v1/sources")
    def sources(t: MaybeAuth):
        need(t, "read", "mirror")
        return {"sources": mirror.status(), "hosts": sorted(mirror.hosts), "epss_date": store.get_meta("epss:date"),
                "objects": store.object_stats(), "queued": store.queue_length()}

    @app.get("/v1/mirror/{host}/{path:path}")
    def mirrored(host: str, path: str, request: Request, t: MaybeAuth):
        need(t, "read", "mirror")
        # The path as the client sent it (still percent-encoded): relayed as it is, not decoded and re-joined
        raw = request.scope.get("raw_path", b"").decode("latin-1")
        prefix = f"/v1/mirror/{host}/"
        if raw.startswith(prefix):
            path = raw[len(prefix):]
        query = request.url.query
        try:
            answer = mirror.epss_answer(path, query) if host == "api.first.org" else None
            if answer is not None:
                return JSONResponse(answer, headers={**MIRROR_HEADERS,
                                                     "X-Feedhub-Fetched-At": _epss_fetched(mirror) or iso(utcnow())})
            obj, stale = mirror.get(host, path, query)
        except NotAllowed:
            raise HTTPException(404, "not mirrored here (host or path not allowed)") from None
        except TooMany:
            raise HTTPException(429, "too many new documents asked for this hour", headers={"Retry-After": "600"}) \
                from None
        except Miss:
            raise HTTPException(404, "not in this copy (offline)", headers={"X-Feedhub-Miss": "1"}) from None
        except FetchError as e:
            raise HTTPException(502, f"upstream: {e}") from None
        headers = {**MIRROR_HEADERS, "X-Feedhub-Fetched-At": obj["origin_fetched_at"]}
        if any(x in obj["content_type"].lower() for x in ("html", "svg", "javascript")):
            headers["Content-Disposition"] = "attachment"
        if stale:
            headers["X-Feedhub-Stale"] = "1"
        if obj["status"] != 200:
            return Response(status_code=404, headers=headers)
        etag = f'"{obj["sha256"]}"'
        headers["ETag"] = etag
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers=headers)
        path_gz = mirror.path(obj["sha256"])
        if "gzip" in request.headers.get("accept-encoding", ""):
            return FileResponse(path_gz, media_type=obj["content_type"], headers={**headers,
                                                                                  "Content-Encoding": "gzip"})

        def body():
            with gzip.open(path_gz, "rb") as f:
                while chunk := f.read(1 << 16):
                    yield chunk
        return StreamingResponse(body(), media_type=obj["content_type"],
                                 headers={**headers, "Content-Length": str(obj["size"])})

    if not cfg.events.enabled:
        return app

    # --- events lane: writes (the 0.1.0 payloads, unchanged) ------------------------------------

    @app.post("/v1/items")
    def post_items(body: Batch, t: Auth):
        need(t, "write", "events", body.site)
        seq = store.add_event(body.site, "items", t.name, body.model_dump())
        return {"seq": seq, "counts": {"received": len(body.items)}}

    @app.post("/v1/sync")
    def post_sync(body: SyncIn, t: Auth):
        need(t, "write", "events", body.site)
        if len({i.key for i in body.items}) != len(body.items):
            raise HTTPException(422, "keys must be unique within a sync")
        data = body.model_dump()
        data["source"] = body.source or t.name
        seq = store.add_event(body.site, "sync", t.name, data)
        return {"seq": seq, "counts": {"received": len(body.items)}}

    @app.post("/v1/runs")
    def post_run(body: RunIn, t: Auth):
        need(t, "write", "events", body.site)
        data = body.model_dump(exclude={"log"})
        if body.every is not None:
            try:
                data["every"] = seconds(body.every)
            except ConfigError as e:
                raise HTTPException(422, str(e)) from None
        else:
            data["every"] = cfg.events.every_for(body.site, body.unit)
        data["finished"] = body.finished or iso(utcnow())
        if body.log:
            text = body.log
            raw = text.encode("utf-8", "replace")
            if len(raw) > cfg.events.max_log_bytes:  # keep the end: that is where a failure is
                text = "[…]\n" + raw[-cfg.events.max_log_bytes:].decode("utf-8", "replace")
            log_id = store.add_log(body.site, text)
            data["log_url"] = f"{cfg.base_url}/v1/logs/{log_id}"
        seq = store.add_event(body.site, "run", t.name, data)
        return {"seq": seq, "counts": {"received": 1}}

    # --- events lane: reads (NetBox) ------------------------------------------------------------

    @app.get("/v1/events")
    def get_events(t: Auth, after: int = 0, site: str | None = None, limit: int = 500):
        need(t, "read", "events", site)
        limit = max(1, min(limit, 2000))
        if site is not None:
            sites = [site]
        else:
            sites = None if t.all_sites else t.sites
        oldest, latest = store.event_bounds()
        events = store.events(after, sites, limit, cfg.events.page_bytes)
        last = events[-1]["seq"] if events else max(after, 0)
        # Events were deleted (keep_days) before this reader got them
        gap = after > 0 and after < oldest - 1
        store.set_meta(f"reader:{t.name}", f"{iso(utcnow())} {last}")
        more = len(events) == limit or (bool(events) and bool(store.events(last, sites, 1)))
        return {"events": events, "last": last, "latest": latest, "oldest": oldest, "gap": gap, "more": more,
                "db": store.get_meta("db_id")}

    @app.get("/v1/logs/{log_id}")
    def get_log(log_id: str, t: Auth):
        need(t, "read", "events")
        entry = store.log(log_id) if len(log_id) == 32 else None
        if entry is None or not t.site_ok(entry["site"]):
            raise HTTPException(404, "no such log (or it is older than log_keep_days)")
        return PlainTextResponse(entry["text"], headers={"X-Feedhub-Site": entry["site"]})

    @app.get("/v1/status")
    def get_status(t: Auth):
        need(t, "read", "events")
        return worker.events_summary(store, cfg, t)

    return app


def _epss_fetched(mirror):
    s = next((s for s in mirror.m.sources if s.kind == "epss"), None)
    return mirror.status()[s.name]["fetched_at"] if s else None
