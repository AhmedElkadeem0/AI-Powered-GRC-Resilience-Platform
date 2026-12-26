"""The GRC service. Run: ./run.sh, or uvicorn grc.api:app --host 127.0.0.1 --port 8419"""
import hmac
import os
from contextlib import asynccontextmanager
from http import HTTPStatus
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import assets, intake, people
from . import db as data
from .team import FINDING_ROUTE, MAX_BODY, ROUTE, Rejection, require

TOKENS = {FINDING_ROUTE: "GRC_RED_TOKEN", ROUTE: "GRC_BLUE_TOKEN"}
state = {}


def service_tokens():
    """Red and Blue each have their own token. Without one, that sender is switched off."""
    tokens = {route: os.getenv(key, "") for route, key in TOKENS.items()}
    known = [token for token in tokens.values() if token]
    if any(len(token) < 32 for token in known) or len(set(known)) != len(known):
        raise RuntimeError("GRC_RED_TOKEN and GRC_BLUE_TOKEN must differ and have at least 32 characters")
    return tokens


@asynccontextmanager
async def start(app):
    data.prepare()
    assets.seed()
    state.update(tokens=service_tokens(), receiver=intake.Receiver(), mode=intake.mode())
    yield


app = FastAPI(title="GRC platform (CNC 419)", lifespan=start)


@app.exception_handler(Rejection)
async def refuse(request, problem):
    return JSONResponse({"error": problem.error, "detail": problem.detail}, problem.status,
                        {"WWW-Authenticate": "Bearer"} if problem.status == HTTPStatus.UNAUTHORIZED else None)


class Screen(StaticFiles):
    """It may load and contact only this server, and no other site may frame it."""
    async def get_response(self, path, scope):
        r = await super().get_response(path, scope)
        r.headers.update({"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src data:; "
                          "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
                          "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-cache"})
        return r


def bearer(authorization):
    kind, _, token = authorization.partition(" ")
    return token.strip() if kind.lower() == "bearer" else ""


def person(authorization: str = Header("")):
    found = people.who(bearer(authorization))
    if not found:
        raise HTTPException(401, "wrong or missing token", {"WWW-Authenticate": "Bearer"})
    return found


Person = Annotated[dict, Depends(person)]


def allowed(right):
    def check(me: Person):
        if right not in me["rights"]:
            raise HTTPException(403, f"your role ({me['title']}) may not do this")
        return me
    return Annotated[dict, Depends(check)]


@app.get("/health")
def health():
    with data.reading() as db:
        db.execute("SELECT 1 FROM assets").fetchone()
    return {"status": "ok", "mode": state["mode"]}


@app.get("/api/v1/me")
def me(who: Person):
    return who | {"mode": state["mode"]}


@app.get("/api/v1/assets/profile")
def profile(schema: str = "2"):
    """API-01. Open to any local reader, because the course contract names no login for it."""
    require(schema == "2", HTTPStatus.BAD_REQUEST, "unsupported_schema", "Only profile schema 2 is published")
    with data.reading() as db:
        return JSONResponse(assets.profiles(db), headers={"X-Asset-Profile-Schema": "2"})


@app.get("/api/v1/assets")
def registry(who: Person):
    with data.reading() as db:
        return assets.everything(db)


@app.put("/api/v1/assets/{asset_id}")
def edit(asset_id: str, change: assets.Edit, who: allowed("edit_assets")):
    return assets.edit(asset_id, change, who["name"])


async def report(request: Request, authorization: str = Header("")):
    """API-03 and API-04. The sender is checked before its message is read."""
    route, given = request.url.path, bearer(authorization).encode()
    owner = next((r for r, token in state["tokens"].items() if token and hmac.compare_digest(token.encode(), given)), None)
    require(owner, HTTPStatus.UNAUTHORIZED, "unauthenticated", "Missing or invalid sender token")
    require(owner == route, HTTPStatus.FORBIDDEN, "forbidden", "This sender cannot use this route")
    body = bytearray()
    async for part in request.stream():
        body += part
        require(len(body) <= MAX_BODY, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "too_large", f"The limit is {MAX_BODY} bytes")
    media = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    status, answer = await run_in_threadpool(state["receiver"].receive, route, media, bytes(body))
    return JSONResponse(answer, status)


for path in TOKENS:
    app.post(path)(report)


@app.get(FINDING_ROUTE)
def findings(who: Person):
    with data.reading() as db:
        return intake.findings(db)


@app.get(ROUTE)
def incidents(who: Person):
    with data.reading() as db:
        return intake.incidents(db)


@app.get("/api/v1/activity")
def activity(who: allowed("read_activity"), find: str = Query("", max_length=200), limit: int = Query(100, ge=1, le=1000)):
    with data.reading() as db:
        return data.activity(db, find, limit)


app.mount("/", Screen(directory=Path(__file__).parent / "static", html=True))
