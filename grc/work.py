"""What waits for the signed-in person (SRS M01-06): each role starts from its own list of work."""
from . import architecture, blue, breach, evidence, models, policies, regulations, reviews, risks, treatment
from .db import soon


def view(db, me, mode):
    can, name, out = set(me["rights"]).__contains__, me["name"].casefold(), []

    def add(rows, one, many, page):
        if n := len(list(rows)):
            out.append({"text": f"1 {one}" if n == 1 else f"{n} {many}", "to": page})
    plans, known = treatment.everything(db)
    papers, ai, after = policies.view(db)["topics"], models.view(db)["models"], reviews.view(db)
    waiting = [p for p in plans if p["state"] == "PENDING_CISO_APPROVAL"]
    others = lambda rows: [x for x in rows if x["who"].casefold() != name]      # noqa: E731  (nobody signs their own work)
    if me["expires_at"] < soon(14):
        out.append({"text": f"Your token stops working on {me['expires_at'][:10]}. Ask whoever runs the platform for a new one", "to": "overview"})
    if can("sign_decisions"):
        add(others(r for r in evidence.rows(db, mode) if r["state"] == "waiting"), "evidence record waits for your check", "evidence records wait for your check", "evidence")
        add(others(waiting), "proposal waits for your signature", "proposals wait for your signature", "treatment")
        add(others(p["version"] for p in papers if p["state"] == "WAITING" and not p["changed"]), "policy waits for your approval", "policies wait for your approval", "policies")
        add(others(x["review"] for x in after if x["review"] and not x["review"]["approval"]), "review waits for your approval", "reviews wait for your approval", "reviews")
        add((m for m in ai if m["state"] in ("NOT_APPROVED", "EXPIRED")), "AI model has no valid decision", "AI models have no valid decision", "models")
    if can("add_evidence"):
        said = blue.view(db, mode).values()
        add((c for s in said for c in s["claims"] if c["state"] == "open"), "statement by Blue has no proof yet", "statements by Blue have no proof yet", "evidence")
        add((s for s in said if s["state"] != "passed_on"), "message from Blue could not be passed on", "messages from Blue could not be passed on", "incidents")
    if can("edit_continuity"):
        cases = breach.view(db)
        add((s for b in cases["breaches"] if not b["closed"] for s in b["steps"] if s["kind"] == "law" and s["state"] in ("open", "late")), "legal deadline is running", "legal deadlines are running", "breaches")
        add(cases["ask"], "incident must be judged: is it a data breach?", "incidents must be judged: are they data breaches?", "breaches")
        add((x for x in after if not x["review"]), "incident has no review yet", "incidents have no review yet", "reviews")
    if can("edit_risks"):
        add((r for r in known.values() if any(e["counts"] and e["fix_waiting"] for e in r["evidence"])), "risk has a reported fix without a confirmed retest", "risks have a reported fix without a confirmed retest", "risks")
        planned = {p["subject"] for p in plans if p["kind"] != "exception" and p["state"] in ("APPROVED", "PENDING_CISO_APPROVAL", "IN_PROGRESS", "OVERDUE", "DONE")}
        add((r for r in known if r not in planned), "risk has no valid treatment", "risks have no valid treatment", "treatment")
        add((p for p in plans if p["state"] == "OVERDUE"), "plan is overdue", "plans are overdue", "treatment")
        recorded = architecture.recorded(db)
        add((a for a, in db.execute("SELECT asset_id FROM assets") if a not in recorded), "system has no recorded dependencies", "systems have no recorded dependencies", "architecture")
        add((m for m in ai if m["counts"]["unknown"]), "AI model has unknown answers", "AI models have unknown answers", "models")
    if can("review_mappings"):
        add((p for p in papers if p["state"] in ("OUTDATED", "REVIEW_DUE")), "policy is outdated or due for review", "policies are outdated or due for review", "policies")
        add((p for p in papers if p["state"] == "NOT_WRITTEN"), "policy is still only a draft", "policies are still only drafts", "policies")
    if can("edit_assets"):
        add(({a for r in known.values() for a in [r["asset_id"]] if any(e["counts"] and e["state"] == "exposed" for e in r["evidence"])}), "asset is exposed to a proven attack. Check its tier and owner", "assets are exposed to a proven attack. Check their tiers and owners", "assets")
    if me["role"] == "auditor":
        add((c for c in regulations.controls(db) if c["broken_by"]), "control is contradicted by a proven attack", "controls are contradicted by a proven attack", "controls")
        add((p for p in plans if p["state"] == "APPROVED"), "signed acceptance or exception to check", "signed acceptances and exceptions to check", "treatment")
        add((p for p in papers if not p["valid"]), "policy has no approved version", "policies have no approved version", "policies")
        add((m for m in ai if m["state"] != "APPROVED"), "AI model is not approved for use", "AI models are not approved for use", "models")
    return out
