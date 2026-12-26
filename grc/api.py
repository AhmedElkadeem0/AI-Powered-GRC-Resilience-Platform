"""The GRC service. Run: ./run.sh, or uvicorn grc.api:app --host 127.0.0.1 --port 8419"""
import base64
import hmac
import json
import os
from contextlib import asynccontextmanager
from http import HTTPStatus
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import (architecture, assets, attack, backup, blue, breach, budget, continuity, contracts, evidence, intake, local_ai, models, people, policies, refused, regulations, report as reports, reviews,
               risks, second_reader, signin, treatment, work)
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
    second_reader.settings()        # a wrong setting should stop the start, not a later request
    data.prepare()
    backup.daily()
    refused.prepare()
    evidence.prepare()
    assets.seed()
    regulations.prepare()
    architecture.prepare()
    risks.prepare()
    treatment.prepare()
    continuity.prepare()
    contracts.prepare()
    breach.prepare()
    reviews.prepare()
    policies.prepare()
    models.prepare()
    local_ai.prepare()
    state.update(signin=signin.SignIn(), tokens=service_tokens(), receiver=intake.Receiver(), mode=intake.mode())
    blue.prepare(state["receiver"])
    yield


app = FastAPI(title="LEDGEX, the GRC platform (CNC 419)", lifespan=start)


@app.exception_handler(Rejection)
async def refuse(request, problem):
    return JSONResponse({"error": problem.error, "detail": problem.detail}, problem.status,
                        {"WWW-Authenticate": "Bearer"} if problem.status == HTTPStatus.UNAUTHORIZED else None)


class Screen(StaticFiles):
    """It may load and contact only this server, and no other site may frame it."""
    async def get_response(self, path, scope):
        r = await super().get_response(path, scope)
        r.headers.update({"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; img-src data:; "
                          "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
                          "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-cache"})
        return r


def bearer(authorization):
    kind, _, token = authorization.partition(" ")
    return token.strip() if kind.lower() == "bearer" else ""


def person(authorization: str = Header("")):
    token = bearer(authorization)
    signed_in = state["signin"].who(token, people.secret)
    found, problem = people.named(signed_in) if signed_in else people.who(token)
    if not found:
        if token:
            refused.count(*problem)
        raise HTTPException(401, f"your {problem[1]}. Ask whoever runs the platform for a new one" if problem[1].endswith("has expired") else "wrong or missing token", {"WWW-Authenticate": "Bearer"})
    return found


Person = Annotated[dict, Depends(person)]


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=signin.LONGEST)


@app.post("/api/v1/login")
def login(x: Login):
    """A session for the screen. The answer never says whether the name or the password was wrong."""
    name, record = people.login(x.username)
    try:
        token = state["signin"].enter(x.username, x.password, name, record)
    except signin.Refused as problem:
        refused.count(name or "Somebody", "too many wrong passwords" if problem.wait else "wrong password" if name else "unknown user name")
        if problem.wait:
            raise HTTPException(429, "too many wrong tries", {"Retry-After": str(problem.wait)}) from None
        raise HTTPException(401, "wrong user name or password") from None
    found, problem = people.named(name)
    if not found:      # said only to somebody who knows the password
        state["signin"].leave(token)
        refused.count(*problem)
        raise HTTPException(401, f"your {problem[1]}. Ask whoever runs the platform" if problem[1].endswith("has expired") else "wrong user name or password")
    with data.changing() as db:
        data.note(db, name, "signed in", name)
    return {"token": token, "name": name, "hours": signin.HOURS}


@app.post("/api/v1/logout")
def logout(who: Person, authorization: str = Header("")):
    state["signin"].leave(bearer(authorization))
    return {"signed_out": True}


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
    using = second_reader.settings()
    return who | {"mode": state["mode"], "second_reader": using and {"model": using[1], "host": using[2]}, "local_ai": bool(local_ai.address())}


@app.get("/api/v1/work")
def waiting_work(who: Person):
    with data.reading() as db:
        return work.view(db, who, state["mode"])


@app.get("/blue/api/v1/assets/profile", include_in_schema=False)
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
    saved = assets.edit(asset_id, change, who["name"])
    if change.version == 0:
        blue.refresh(state["receiver"], asset=asset_id)
    return saved


async def message(request, route, given):
    """The sender is checked before its message is read."""
    owner = next((r for r, token in state["tokens"].items() if token and hmac.compare_digest(token.encode(), given)), None)
    if owner != route:
        await run_in_threadpool(refused.count, f"Somebody as {intake.SENDERS[route]}", "wrong route" if owner else "unknown token" if given else "no token")
    require(owner, HTTPStatus.UNAUTHORIZED, "unauthenticated", "Missing or invalid sender token")
    require(owner == route, HTTPStatus.FORBIDDEN, "forbidden", "This sender cannot use this route")
    body = bytearray()
    async for part in request.stream():
        body += part
        if len(body) > MAX_BODY:
            await run_in_threadpool(refused.count, intake.SENDERS[route], "message too large")
        require(len(body) <= MAX_BODY, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "too_large", f"The limit is {MAX_BODY} bytes")
    return bytes(body)


async def report(request: Request, authorization: str = Header("")):
    """API-03 and API-04."""
    route = request.url.path
    body = await message(request, route, bearer(authorization).encode())
    media = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    status, answer = await run_in_threadpool(state["receiver"].receive, route, media, body)
    if route == FINDING_ROUTE and status == HTTPStatus.CREATED:
        with data.reading() as db:
            runs = {json.loads(db.execute("SELECT content FROM findings WHERE finding_id = ?", (i,)).fetchone()[0])["exercise_run_id"] for i in answer["record_ids"]}
        for run in runs:
            await run_in_threadpool(blue.refresh, state["receiver"], run=run)
    return JSONResponse(answer, status)


@app.post("/blue/api/v1/incidents", status_code=202)
async def from_blue(request: Request, authorization: str = Header(""), only_new: bool = False):
    """The real Blue system, in its own format. It cannot send a bearer token, but its GRC_URL can hold a name and the token."""
    kind, _, pair = authorization.partition(" ")
    try:
        given = base64.b64decode(pair, validate=True).partition(b":")[2] if kind.lower() == "basic" else b""
    except ValueError:
        given = b""
    return await run_in_threadpool(blue.receive, state["receiver"], await message(request, ROUTE, given), only_new)


@app.get("/api/v1/blue")
def blue_messages(who: Person):
    with data.reading() as db:
        return blue.view(db, state["mode"])


for path in TOKENS:
    app.post(path)(report)


@app.get(FINDING_ROUTE)
def findings(who: Person):
    with data.reading() as db:
        return [row | {"technique": attack.view(db, row["finding"]["mitre_technique_id"], row["finding"]["target_asset"])} for row in intake.findings(db)]


@app.get(ROUTE)
def incidents(who: Person):
    with data.reading() as db:
        return [row | {"technique": attack.view(db, row["incident"]["mitre_technique_id"], row["incident"]["target_asset"]),
                       "outside_exercise": row["incident"]["exercise_run_id"] == blue.alone(row["incident"]["incident_id"])} for row in intake.incidents(db)]


async def whole(request):
    """An uploaded file, refused as soon as it is too large."""
    body = bytearray()
    async for part in request.stream():
        body += part
        require(len(body) <= regulations.MOST_BYTES, HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "too_large", "The limit is 10 MB")
    return bytes(body)


@app.get("/api/v1/documents")
def documents(who: Person):
    with data.reading() as db:
        return regulations.documents(db)


@app.post("/api/v1/documents", status_code=201)
async def upload(request: Request, who: allowed("add_documents"), document_id: str = Query(max_length=40), name: str = Query(max_length=300)):
    """The file itself is the body. It is read in a separate, limited process."""
    added = await run_in_threadpool(regulations.upload, await whole(request), document_id, name, who["name"])
    local_ai.learn()
    return added


@app.get("/api/v1/documents/{document_id}")
def document(document_id: str, who: Person):
    with data.reading() as db:
        return policies.trace(db, regulations.analyse(db, document_id))


@app.get("/api/v1/documents/{document_id}/report")
def document_report(document_id: str, who: Person):
    with data.reading() as db:
        return HTMLResponse(reports.build(policies.trace(db, regulations.analyse(db, document_id)), who["name"]))


@app.post("/api/v1/documents/{document_id}/second-reading", status_code=202)
def second_reading(document_id: str, who: allowed("add_documents")):
    """Sends the text of the document to the hosted model. Only a person can start this."""
    return second_reader.start(document_id, who["name"])


@app.get("/api/v1/documents/{document_id}/second-reading")
def second_reading_status(document_id: str, who: Person):
    with data.reading() as db:
        return second_reader.status(db, document_id)


@app.put("/api/v1/documents/{document_id}/reading")
def reading(document_id: str, change: regulations.Reading, who: allowed("review_mappings")):
    return regulations.correct_reading(document_id, change, who["name"])


@app.put("/api/v1/decisions")
def decide(change: regulations.Decision, who: Person):
    right = "decide_conflicts" if change.kind == "conflict" else "review_mappings"
    if right not in who["rights"]:
        raise HTTPException(403, f"your role ({who['title']}) may not do this")
    return regulations.decide(change, who["name"])


@app.get("/api/v1/clauses")
def clauses(who: Person, find: str = Query(min_length=2, max_length=300)):
    with data.reading() as db:
        how, close, found = local_ai.search(db, find)
    return {"how": how, "close": close, "clauses": found}


@app.get("/api/v1/ai/draft")
def ai_draft(who: Person):
    return local_ai.draft(who["name"])


@app.post("/api/v1/ai/threats/{asset_id}", status_code=202)
def ai_threats(asset_id: str, who: allowed("edit_risks")):
    return local_ai.start(asset_id, who["name"])


@app.get("/api/v1/duties")
def duties(who: Person):
    return regulations.LABEL


@app.get("/api/v1/controls")
def controls(who: Person):
    with data.reading() as db:
        return regulations.controls(db)


@app.get("/api/v1/risks")
def risk_register(who: Person):
    with data.reading() as db:
        return risks.view(db)


@app.post("/api/v1/risks", status_code=201)
def add_risk(change: risks.Edit, who: allowed("edit_risks")):
    return risks.edit(None, change, who["name"])


@app.put("/api/v1/risks/{risk_id}")
def edit_risk(risk_id: str, change: risks.Edit, who: allowed("edit_risks")):
    return risks.edit(risk_id, change, who["name"])


@app.put("/api/v1/risks/{risk_id}/evidence")
def risk_evidence(risk_id: str, change: risks.Evidence, who: allowed("edit_risks")):
    return risks.decide(risk_id, change, who["name"])


@app.put("/api/v1/risk-method")
def risk_method(change: risks.Method, who: allowed("choose_method")):
    return risks.choose(change, who["name"])


@app.put("/api/v1/risk-weights")
def risk_weights(change: risks.Weights, who: allowed("choose_method")):
    return risks.weigh(change, who["name"])


@app.get("/api/v1/treatments")
def treatments(who: Person):
    with data.reading() as db:
        return treatment.view(db)


@app.post("/api/v1/risks/{risk_id}/treatment", status_code=201)
def plan_treatment(risk_id: str, change: treatment.Plan, who: allowed("edit_risks")):
    return treatment.plan(risk_id, change, who["name"])


@app.post("/api/v1/exceptions", status_code=201)
def propose_exception(change: treatment.Exemption, who: allowed("edit_risks")):
    return treatment.exempt(change, who["name"])


@app.put("/api/v1/proposals/{n}/decision")
def sign(n: int, change: treatment.Verdict, who: Person):
    if treatment.NEEDS[change.decided] not in who["rights"]:
        raise HTTPException(403, f"your role ({who['title']}) may not do this")
    return treatment.decide(n, change, who["name"])


@app.get("/api/v1/portfolio")
def portfolio(who: Person, limit: int = Query(alias="budget", ge=0, le=1_000_000_000)):
    with data.reading() as db:
        plans, known = treatment.everything(db)
        return budget.best(list(known.values()), limit, sorted({s for p in plans if p["state"] == "DONE" for s in p["safeguards"]}), weights=risks.weights(db)["content"])


@app.get("/api/v1/continuity")
def recovery(who: Person, limit: int | None = Query(None, alias="budget", ge=0, le=1_000_000_000)):
    with data.reading() as db:
        return continuity.view(db, limit)


@app.put("/api/v1/continuity/{asset_id}")
def recovery_targets(asset_id: str, change: continuity.Targets, who: allowed("edit_continuity")):
    return continuity.change(asset_id, change, who["name"])


@app.get("/api/v1/contracts")
def supplier_contracts(who: Person):
    with data.reading() as db:
        return contracts.view(db)


@app.post("/api/v1/contracts", status_code=201)
async def add_contract(request: Request, who: allowed("edit_continuity"), name: str = Query(max_length=300), asset_id: str = Query(max_length=60)):
    return await run_in_threadpool(contracts.upload, await whole(request), name, asset_id, who["name"])


@app.get("/api/v1/breaches")
def breaches(who: Person):
    with data.reading() as db:
        return breach.view(db)


@app.post("/api/v1/breaches", status_code=201)
def open_breach(change: breach.Breach, who: allowed("edit_continuity")):
    return breach.record(None, change, who["name"])


@app.put("/api/v1/breaches/{breach_id}")
def change_breach(breach_id: str, change: breach.Breach, who: allowed("edit_continuity")):
    return breach.record(breach_id, change, who["name"])


@app.put("/api/v1/breaches/{breach_id}/steps")
def breach_step(breach_id: str, change: breach.Step, who: allowed("edit_continuity")):
    return breach.step(breach_id, change, who["name"])


@app.get("/api/v1/reviews")
def after_action(who: Person):
    with data.reading() as db:
        return reviews.view(db)


@app.put("/api/v1/reviews/{incident_id}")
def write_review(incident_id: str, change: reviews.Review, who: allowed("edit_continuity")):
    return reviews.write(incident_id, change, who["name"])


@app.put("/api/v1/reviews/{incident_id}/approval")
def approve_review(incident_id: str, change: reviews.Approval, who: allowed("sign_decisions")):
    return reviews.approve(incident_id, change, who["name"])


@app.get("/api/v1/reviews/{incident_id}/report")
def review_report(incident_id: str, who: Person):
    with data.reading() as db:
        return HTMLResponse(reviews.document(reviews.one(db, incident_id), who["name"]))


@app.get("/api/v1/policies")
def policy_documents(who: Person):
    with data.reading() as db:
        return policies.view(db)


@app.put("/api/v1/policies/{topic}")
def write_policy(topic: str, change: policies.Save, who: allowed("review_mappings")):
    return policies.write(topic, change, who["name"])


@app.put("/api/v1/policies/{topic}/approval")
def approve_policy(topic: str, change: policies.Approval, who: allowed("sign_decisions")):
    return policies.approve(topic, change, who["name"])


@app.get("/api/v1/policies/{topic}/report")
def policy_report(topic: str, who: Person):
    with data.reading() as db:
        return HTMLResponse(policies.document(policies.one(db, topic), who["name"]))


@app.get("/api/v1/models")
def ai_models(who: Person):
    with data.reading() as db:
        return models.view(db)


@app.post("/api/v1/models", status_code=201)
def add_model(change: models.Edit, who: allowed("edit_risks")):
    return models.edit(None, change, who["name"])


@app.put("/api/v1/models/{model_id}")
def edit_model(model_id: str, change: models.Edit, who: allowed("edit_risks")):
    return models.edit(model_id, change, who["name"])


@app.put("/api/v1/models/{model_id}/approval")
def approve_model(model_id: str, change: models.Approval, who: allowed("sign_decisions")):
    return models.approve(model_id, change, who["name"])


@app.put("/api/v1/architecture/{asset_id}")
def edit_dependencies(asset_id: str, change: architecture.Edit, who: allowed("edit_risks")):
    return architecture.edit(asset_id, change, who["name"])


@app.get("/api/v1/architecture")
def dependencies(who: Person):
    with data.reading() as db:
        return architecture.view(db, risks.register(db), risks.all_findings(db))


@app.get("/api/v1/quality")
def quality(who: Person):
    return regulations.quality()


@app.get("/api/v1/activity")
def activity(who: allowed("read_activity"), find: str = Query("", max_length=200), limit: int = Query(100, ge=1, le=1000)):
    with data.reading() as db:
        return data.activity(db, find, limit) | {"refused": refused.view(db), "backup": backup.newest()}


@app.get("/api/v1/evidence")
def evidence_records(who: Person):
    with data.reading() as db:
        return evidence.view(db, state["mode"])


@app.post("/api/v1/evidence", status_code=201)
def add_evidence(entry: evidence.Entry, who: allowed("add_evidence")):
    return evidence.add(entry, who["name"], state["receiver"])


@app.put("/api/v1/evidence/{ref}/decision")
def decide_evidence(ref: str, change: evidence.Verdict, who: allowed("sign_decisions")):
    done = evidence.decide(ref, change, who["name"], state["mode"])
    blue.refresh(state["receiver"], ref=ref)
    return done


app.mount("/", Screen(directory=Path(__file__).parent / "static", html=True))
