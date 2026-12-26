"""Recovery targets and recovery sites (SRS M12-01, M12-02).

RTO + WRT <= MTD always holds: the platform refuses targets that break it, refuses an asset edit that would break it, and the
database refuses both as well. Data loss is a separate question. It describes the backups as they are, so a loss beyond the
RPO is saved and shown as failed. The judgement itself is the team's validator, unchanged.
"""
import json

from pydantic import Field

from . import assets, risks
from . import db as data
from .architecture import recorded
from .risks import Strict, text
from .team import ROOT, conflict, invalid, now, require

import bia_validator as team  # noqa: E402  (found through grc.team)

START = json.loads((ROOT / "data/recovery.json").read_text(encoding="utf-8"))
SITES = sorted(START["sites"], key=lambda s: s["cost"])
SCHEMA = """
CREATE TABLE IF NOT EXISTS recovery (
    asset_id TEXT PRIMARY KEY REFERENCES assets(asset_id),
    rto_minutes INTEGER NOT NULL CHECK (rto_minutes >= 0),
    wrt_minutes INTEGER NOT NULL CHECK (wrt_minutes >= 0),
    data_loss_minutes INTEGER NOT NULL CHECK (data_loss_minutes >= 0),
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    updated_by TEXT NOT NULL
);
""" + "".join(f"""
CREATE TRIGGER IF NOT EXISTS recovery_fits_{what.lower()} BEFORE {what} ON recovery
WHEN NEW.rto_minutes + NEW.wrt_minutes > (SELECT mtd_minutes FROM assets WHERE asset_id = NEW.asset_id)
BEGIN SELECT RAISE(ABORT, 'RTO + WRT must not exceed MTD'); END;
""" for what in ("INSERT", "UPDATE")) + """
CREATE TRIGGER IF NOT EXISTS asset_keeps_recovery BEFORE UPDATE OF mtd_minutes ON assets
WHEN NEW.mtd_minutes < (SELECT rto_minutes + wrt_minutes FROM recovery WHERE asset_id = NEW.asset_id)
BEGIN SELECT RAISE(ABORT, 'RTO + WRT must not exceed MTD'); END;
"""
Minutes = Field(ge=0, le=5_256_000)


class Targets(Strict):
    rto_minutes: int = Minutes
    wrt_minutes: int = Minutes
    data_loss_minutes: int = Minutes
    version: int = Field(ge=0)
    reason: text(5, 1000)


def prepare():
    with data.reading() as db:
        fresh = not db.execute("SELECT 1 FROM sqlite_master WHERE name = 'recovery'").fetchone()
        db.executescript(SCHEMA)
    if fresh:
        with data.changing() as db:
            limits = {a["asset_id"]: a["mtd_minutes"] for a in assets.everything(db)}
            rows = {k: r for k, r in START["assets"].items() if k in limits and r["rto_minutes"] + r["wrt_minutes"] <= limits[k]}
            for asset_id, row in rows.items():
                save(db, asset_id, row, 1, "GRC")
            data.note(db, "GRC", "sample recovery targets loaded", "recovery", count=len(rows))


def save(db, asset_id, row, version, who):
    db.execute("INSERT INTO recovery VALUES (?,?,?,?,?,?,?) ON CONFLICT (asset_id) DO UPDATE SET rto_minutes = excluded.rto_minutes, wrt_minutes = excluded.wrt_minutes, data_loss_minutes = excluded.data_loss_minutes, version = excluded.version, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
               (asset_id, row["rto_minutes"], row["wrt_minutes"], row["data_loss_minutes"], version, now(), who))


def judge(asset, row):
    return team.evaluate({k: row[k] for k in ("rto_minutes", "wrt_minutes", "data_loss_minutes")} | {k: asset[k] for k in ("mtd_minutes", "rpo_minutes")})


def targets(db):
    return {r["asset_id"]: dict(r) for r in db.execute("SELECT * FROM recovery")}


def change(asset_id, new, who):
    with data.changing() as db:
        asset = next((a for a in assets.everything(db) if a["asset_id"] == asset_id), None)
        require(asset, 404, "not_found", "There is no such asset")
        old, row = targets(db).get(asset_id), new.model_dump(exclude={"version", "reason"})
        conflict(new.version == (old["version"] if old else 0), "changed_meanwhile", "These targets were changed since you opened them. Load them again")
        result = judge(asset, row)
        invalid(result["recovery_time"]["passed"], "too_slow", result["recovery_time"]["explanation"].rstrip("."))
        changed = {k: {"from": old and old[k], "to": v} for k, v in row.items() if not old or old[k] != v}
        invalid(changed, "nothing_changed", "Nothing was changed")
        save(db, asset_id, row, new.version + 1, who)
        data.note(db, who, "recovery targets changed" if old else "recovery targets set", asset_id, reason=new.reason, changes=changed)
    return result


def site_for(asset, row):
    """(cheapest site that is ready in time, minutes available, why the cheaper ones do not fit)."""
    left, passed = asset["mtd_minutes"] - (row["wrt_minutes"] if row else 0), []
    for site in SITES:
        if site["ready_minutes"] > left:
            passed.append(f"{site['name']}: ready after {site['ready_minutes']} minutes, and only {left} are left")
        elif site["id"] == "shared" and asset["criticality_tier"] <= 2:
            passed.append("Shared site: not for tier 1 and 2, because the partner may need it on the same day")
        else:
            return site, left, passed
    return None, left, passed


def view(db, budget=None):
    everything, rows, out, links = assets.everything(db), targets(db), [], recorded(db)
    limits = {a["asset_id"]: a for a in everything}
    for asset in everything:
        row = rows.get(asset["asset_id"])
        site, left, passed = site_for(asset, row)
        slow = [need for group in links.get(asset["asset_id"], {"needs": []})["needs"] for need in [min((n for n in group if n in rows), key=lambda n: rows[n]["rto_minutes"] + rows[n]["wrt_minutes"], default=None)]
                if need and rows[need]["rto_minutes"] + rows[need]["wrt_minutes"] > asset["mtd_minutes"]]
        out.append({k: asset[k] for k in ("asset_id", "name", "criticality_tier", "mtd_minutes", "rpo_minutes")} | {"targets": row, "result": row and judge(asset, row),
                    "waits_for": [{"name": limits[n]["name"], "minutes": rows[n]["rto_minutes"] + rows[n]["wrt_minutes"]} for n in slow], "site": site, "left": left, "passed_over": passed})
    left = budget
    for x in out:      # the most critical first, as the registry sorts them
        x["paid"] = bool(x["site"]) and (left is None or x["site"]["cost"] <= left)
        if x["paid"] and left is not None:
            left -= x["site"]["cost"]
    return {"assets": out, "sites": SITES, "budget": budget, "needed": sum(x["site"]["cost"] for x in out if x["site"]), "spent": sum(x["site"]["cost"] for x in out if x["paid"] and x["site"])}
