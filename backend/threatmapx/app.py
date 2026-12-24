"""HTTP API and dashboard server. Start with: uvicorn threatmapx.app:app"""
import asyncio
import contextlib
import ipaddress
import logging
import re
import threading
import zlib
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from threatmapx import __version__, blocking, geo, news, totals
from threatmapx.auth import COOKIE, SESSION_SECONDS, Auth
from threatmapx.config import Settings
from threatmapx.hub import Hub
from threatmapx.model import DEFAULT_PATH, RequestModel
from threatmapx.parsers import client_key, guess_source
from threatmapx.service import Service
from threatmapx.store import Store

log = logging.getLogger("threatmapx")
AGENT_FILE = Path(__file__).resolve().parents[2] / "agent" / "threatmapx_agent.py"
MAX_BATCH_BYTES = 8 * 1024 * 1024
MAX_UPLOAD_BYTES = 64 * 1024 * 1024  # after unpacking


class Login(BaseModel):
    password: str = Field(max_length=200)


class NewServer(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    country: str | None = Field(default=None, pattern="^[A-Z]{2}$")
    test: bool = False  # left out of the lifetime totals


class Batch(BaseModel):
    batch: str = Field(min_length=8, max_length=64)
    source: Literal["web", "ssh"]
    tz_offset: int = Field(default=0, ge=-840, le=840)
    lines: list[Annotated[str, Field(max_length=16384)]] = Field(max_length=5000)


class AgentState(BaseModel):
    version: str = Field(max_length=20)
    blocking: Literal["active", "off", "error"]
    detail: str = Field(default="", max_length=300)
    applied: list[Annotated[str, Field(max_length=50)]] = Field(default=[], max_length=10_000)


class NewBlock(BaseModel):
    ip: str = Field(max_length=50)
    hours: float | None = Field(default=24, gt=0, le=24 * 365)
    incident_id: int | None = None


class Status(BaseModel):
    status: Literal["open", "handled", "false_alarm"]


class Policy(BaseModel):
    auto_block: bool
    min_severity: int = Field(ge=35, le=100)
    hours: float = Field(gt=0, le=24 * 365)
    never_block: list[Annotated[str, Field(max_length=50)]] = Field(max_length=200)


def _alerter(url: str):
    """Post serious incidents to a Slack or Discord webhook. Runs in its own thread, never blocks ingest."""
    def send(incident: dict) -> None:
        text = f"{incident['level'].upper()}: {incident['label']}. {incident['summary']} {incident['outcome_text']}"
        # Text from the log could contain mentions such as @everyone.
        text = text.replace("@", "@\u200b").replace("<", "&lt;")
        with contextlib.suppress(httpx.HTTPError):
            httpx.post(url, json={"text": text, "content": text[:1900], "allowed_mentions": {"parse": []}}, timeout=8)
    if not url:
        return lambda incident: None
    return lambda incident: threading.Thread(target=send, args=(incident,), daemon=True).start()


def _unpack(chunks: list[bytes]) -> Iterator[str]:
    """Lines of an uploaded log, unzipping .gz and refusing files that unpack to something huge."""
    if chunks and chunks[0][:2] == b"\x1f\x8b":
        unzip, out, total = zlib.decompressobj(wbits=31), [], 0
        for chunk in chunks:
            while chunk:
                piece = unzip.decompress(chunk, MAX_UPLOAD_BYTES - total + 1)
                total += len(piece)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "The unpacked file is larger than 64 MB. Split it and upload the parts.")
                out.append(piece)
                chunk = unzip.unconsumed_tail
        chunks = out
    return iter(b"".join(chunks).decode("utf-8", errors="replace").splitlines())


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    hub, store = Hub(), Store(settings.db_path)
    auth = Auth(store, settings.password)
    geo_db = geo.Geo(settings.geoip_db)
    service = Service(store, geo_db, RequestModel() if DEFAULT_PATH.exists() else None, hub.publish, _alerter(settings.alert_webhook))

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI):
        hub.loop = asyncio.get_running_loop()
        if auth.new_password:
            log.warning("First start. Your dashboard password is: %s (set THREATMAPX_PASSWORD to choose your own)", auth.new_password)
        if geo_db.reader is None:
            log.warning("No country database at %s, so attackers have no place on the map. Run: python -m threatmapx.fetch_geoip", settings.geoip_db)

        async def housekeeping() -> None:
            while True:
                await asyncio.to_thread(totals.prune, store, settings.retention_days)
                await asyncio.sleep(3600)
        task = asyncio.create_task(housekeeping())
        yield
        task.cancel()

    app = FastAPI(title="ThreatMapX", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.service, app.state.auth = service, auth

    def peer(request: Request | WebSocket) -> str:
        """The visitor's address. X-Forwarded-For counts only as far as trusted proxies wrote it."""
        if settings.trusted_proxies:
            hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
            if len(hops) >= settings.trusted_proxies:
                return hops[-settings.trusted_proxies]
        return request.client.host if request.client else "unknown"

    def same_origin(request: Request | WebSocket) -> bool:
        origin = request.headers.get("origin")
        return not origin or urlsplit(origin).netloc == request.headers.get("host")

    def owner(request: Request) -> None:
        if not auth.valid(request.cookies.get(COOKIE)):
            raise HTTPException(401, "Please log in.")
        if request.method != "GET" and not same_origin(request):
            raise HTTPException(403, "This request came from another website.")

    def agent(request: Request) -> dict:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        server = service.server_by_token(token) if scheme.lower() == "bearer" else None
        if server is None:
            raise HTTPException(401, "Unknown agent token.")
        return server

    Owner, Agent = [Depends(owner)], Annotated[dict, Depends(agent)]

    @app.middleware("http")
    async def guard(request: Request, call_next):
        length = request.headers.get("content-length", "0")
        if request.url.path.startswith("/api/") and request.url.path != "/api/upload" and (
                not length.isdigit() or int(length) > MAX_BATCH_BYTES or "chunked" in request.headers.get("transfer-encoding", "")):
            return PlainTextResponse("Request too large.", 413)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; connect-src 'self' ws: wss:; worker-src 'self' blob:; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # ── Session ──
    @app.get("/api/session")
    def session(request: Request) -> dict:
        return {"app": "threatmapx", "version": __version__, "logged_in": auth.valid(request.cookies.get(COOKIE))}

    @app.post("/api/login")
    def login(body: Login, request: Request, response: Response) -> dict:
        client = peer(request)
        if not auth.allowed(client):
            raise HTTPException(429, "Too many wrong passwords. Wait five minutes.")
        token = auth.login(body.password, client)
        if token is None:
            raise HTTPException(401, "That password is wrong.")
        response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, httponly=True, samesite="strict", secure=settings.secure_cookies)
        return {"logged_in": True}

    @app.post("/api/logout", dependencies=Owner)
    def logout(request: Request, response: Response) -> dict:
        auth.logout(request.cookies.get(COOKIE))
        response.delete_cookie(COOKIE)
        return {"logged_in": False}

    # ── Agent API ──
    @app.post("/api/agent/logs")
    def agent_logs(body: Batch, server: Agent, request: Request) -> dict:
        if not server["country"] and (country := geo_db.country(client_key(peer(request)) or "")):
            with store.write() as db:
                db.execute("UPDATE servers SET country=? WHERE id=?", (country, server["id"]))
        return service.ingest(server, body.source, body.lines, body.tz_offset, body.batch)

    @app.post("/api/agent/sync")
    def agent_sync(body: AgentState, server: Agent) -> dict:
        return service.sync(server, body.version, body.blocking, body.detail, sorted(set(body.applied)))

    @app.get("/agent.py", response_class=PlainTextResponse)
    def agent_file() -> str:
        return AGENT_FILE.read_text(encoding="utf-8")

    # ── Dashboard API ──
    @app.get("/api/overview", dependencies=Owner)
    def overview() -> dict:
        return service.overview()

    @app.get("/api/totals", dependencies=Owner)
    def get_totals() -> dict:
        return totals.view(store)

    @app.get("/api/incidents", dependencies=Owner)
    def incidents(limit: int = 200, before: float | None = None, server_id: int | None = None, ip: str | None = None) -> list[dict]:
        return service.incidents(max(1, min(limit, 500)), before, server_id, ip)

    @app.patch("/api/incidents/{incident_id}", dependencies=Owner)
    def set_status(incident_id: int, body: Status) -> dict:
        view = service.set_status(incident_id, body.status)
        if view is None:
            raise HTTPException(404, "That incident no longer exists.")
        return view

    @app.get("/api/incidents/{incident_id}/model", dependencies=Owner)
    def model_view(incident_id: int) -> list[dict]:
        """Character-by-character view of why the model flagged each piece of evidence."""
        view = service.incident(incident_id)
        if view is None or service.model is None:
            raise HTTPException(404, "That incident no longer exists.")
        return [service.model.explain(e["piece"]) for e in view["evidence"] if e.get("piece")]

    @app.get("/api/servers", dependencies=Owner)
    def servers() -> list[dict]:
        return [service.server_view(r) for r in store.all("SELECT * FROM servers ORDER BY id")]

    @app.post("/api/servers", dependencies=Owner, status_code=201)
    def add_server(body: NewServer) -> dict:
        server, token = service.add_server(body.name.strip() or "Server", country=body.country, test=body.test)
        hub.publish({"type": "servers"})
        return {"server": server, "token": token}

    @app.delete("/api/servers/{server_id}", dependencies=Owner, status_code=204)
    def delete_server(server_id: int) -> None:
        service.delete_server(server_id)
        hub.publish({"type": "refresh"})

    @app.post("/api/upload", dependencies=Owner, status_code=201)
    async def upload(request: Request, name: str = "Uploaded log") -> dict:
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                raise HTTPException(413, "That file is larger than 64 MB. Split it and upload the parts.")
            chunks.append(chunk)

        def analyse() -> dict:
            try:
                lines = list(_unpack([b"".join(chunks)]))
            except zlib.error as error:
                raise HTTPException(422, "That .gz file is damaged.") from error
            source = guess_source(lines)
            if source is None:
                raise HTTPException(422, "This doesn't look like an nginx, Apache or Caddy access log, or an SSH log.")
            server, _ = service.add_server(re.sub(r"[^\w .\-()]", "_", name)[:60] or "Uploaded log", kind="upload")
            row = store.one("SELECT * FROM servers WHERE id=?", server["id"])
            result = service.ingest(row, source, lines, live=False)
            return {"server": service.server_view(store.one("SELECT * FROM servers WHERE id=?", server["id"])), "source": source} | result
        result = await asyncio.to_thread(analyse)
        hub.publish({"type": "refresh"})
        return result

    @app.get("/api/blocks", dependencies=Owner)
    def blocks() -> list[dict]:
        return [service.block_view(b) for b in store.active_blocks()]

    @app.post("/api/blocks", dependencies=Owner, status_code=201)
    def add_block(body: NewBlock, request: Request) -> dict:
        if client_key(body.ip.strip().partition("/")[0]) == client_key(peer(request)):
            raise HTTPException(422, "This is the address you are using now. Blocking it would lock you out.")
        incident = service.incident(body.incident_id) if body.incident_id else None
        try:
            return service.block(body.ip, incident["label"] if incident else "Blocked by hand", body.hours, body.incident_id)
        except ValueError as problem:
            raise HTTPException(422, str(problem)) from problem

    @app.delete("/api/blocks/{block_id}", dependencies=Owner, status_code=204)
    def remove_block(block_id: int) -> None:
        service.unblock(block_id)

    @app.get("/api/policy", dependencies=Owner)
    def policy(request: Request) -> dict:
        return store.policy() | {"your_address": peer(request)}

    @app.put("/api/policy", dependencies=Owner)
    def save_policy(body: Policy) -> dict:
        for entry in body.never_block:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as error:
                raise HTTPException(422, f"“{entry}” is not an address or a range such as 203.0.113.0/24.") from error
        store.set_setting("policy", body.model_dump())
        # An address added to the list must be let in now, not when its block runs out.
        for block in store.active_blocks():
            if blocking.refuse_reason(block["ip"], body.never_block):
                service.unblock(block["id"])
        return store.policy()

    @app.get("/api/model", dependencies=Owner)
    def model_info() -> dict:
        return service.model.info | {"threshold": service.model.threshold} if service.model else {}

    @app.get("/api/news", dependencies=Owner)
    def get_news() -> list[dict]:
        return news.headlines()

    @app.websocket("/api/live")
    async def live(ws: WebSocket) -> None:
        if not auth.valid(ws.cookies.get(COOKIE)) or not same_origin(ws):
            await ws.close(code=4401)
            return
        await hub.serve(ws)

    if settings.frontend_dir.is_dir():
        app.mount("/", StaticFiles(directory=settings.frontend_dir, html=True), name="dashboard")
    return app


def __getattr__(name: str):
    # Built on first use, so importing this module in tests does not create a database.
    if name == "app":
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
        globals()["app"] = create_app()
        return globals()["app"]
    raise AttributeError(name)
