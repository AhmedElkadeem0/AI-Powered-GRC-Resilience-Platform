"""The asset registry (SRS M01-01) and the profile that Red and Blue read (API-01, M01-02)."""
import json
import sqlite3
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from . import db as data
from .team import PROFILE_SCHEMA, ROOT, check_schema, conflict, invalid, make_validator, now

SEED = ROOT / "data/assets.json"
PROFILE = ("asset_id", "hostname", "ip_or_url", "criticality_tier", "mtd_minutes", "rpo_minutes", "applicable_standards")
OWN = ("name", "kind", "business_owner", "purpose")      # kept here, not published
schema = make_validator(PROFILE_SCHEMA)


def text(longest):
    return Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=longest)]


class Asset(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    name: text(80)
    kind: Literal["web_app", "api", "llm_chatbot", "database", "windows_ad", "linux_host", "firewall"]
    business_owner: text(80)
    purpose: text(300)
    hostname: text(253)
    ip_or_url: text(300)
    criticality_tier: int = Field(ge=1, le=4)
    mtd_minutes: int = Field(ge=0, le=5_256_000)      # ten years
    rpo_minutes: int = Field(ge=0, le=5_256_000)
    applicable_standards: list[text(60)] = Field(max_length=20)

    @field_validator("business_owner")
    @classmethod
    def a_role(cls, value):
        if "@" in value:
            raise ValueError("name a role, not a person's address: the registry holds no personal data")
        return value


class Edit(Asset):
    version: int = Field(ge=0)      # the version the editor saw; 0 for a new asset
    reason: text(500)


def load(row):
    return dict(row) | {"applicable_standards": json.loads(row["applicable_standards"])}


def everything(db):
    return [load(row) for row in db.execute("SELECT * FROM assets ORDER BY criticality_tier, asset_id")]


def profiles(db):
    return [{key: row[key] for key in PROFILE} for row in everything(db)]


def tiers(db):
    return dict(map(tuple, db.execute("SELECT asset_id, criticality_tier FROM assets")))


def save(db, asset_id, asset, version, who):
    row = {"asset_id": asset_id} | asset
    check_schema([{key: row[key] for key in PROFILE}], schema, "invalid_asset")
    row |= {"applicable_standards": json.dumps(asset["applicable_standards"]), "version": version, "updated_at": now(), "updated_by": who}
    try:
        db.execute(f"INSERT INTO assets ({', '.join(row)}) VALUES ({', '.join(':' + key for key in row)}) ON CONFLICT (asset_id) DO UPDATE SET "
                   + ", ".join(f"{key} = excluded.{key}" for key in row if key != "asset_id"), row)
    except sqlite3.IntegrityError:
        conflict(False, "address_in_use", "Another asset already has this hostname or address")


def edit(asset_id, change, who):
    """Add or change one asset. Someone who edits an old copy is told, and overwrites nothing."""
    asset = change.model_dump(exclude={"version", "reason"})
    with data.changing() as db:
        row = db.execute("SELECT * FROM assets WHERE asset_id = ?", (asset_id,)).fetchone()
        before = load(row) if row else None
        conflict(change.version == (before["version"] if before else 0), "changed_meanwhile",
                 "This asset was changed since you opened it. Load it again" if before and change.version
                 else "An asset with this ID already exists" if before else "This asset does not exist")
        changed = {key: {"from": before[key] if before else None, "to": value} for key, value in asset.items()
                   if not before or before[key] != value}
        invalid(changed, "nothing_changed", "Nothing was changed")
        goal = db.execute("SELECT rto_minutes + wrt_minutes FROM recovery WHERE asset_id = ?", (asset_id,)).fetchone()
        invalid(not goal or goal[0] <= asset["mtd_minutes"], "too_slow", f"The recovery plan needs {goal and goal[0]} minutes, more than this longest downtime. Change the recovery targets first")
        save(db, asset_id, asset, change.version + 1, who)
        data.note(db, who, "asset changed" if before else "asset added", asset_id, reason=change.reason, changes=changed)
        return load(db.execute("SELECT * FROM assets WHERE asset_id = ?", (asset_id,)).fetchone())


def seed():
    """Fill an empty registry with the synthetic company. An invalid file stops the start."""
    with data.changing() as db:
        if db.execute("SELECT 1 FROM assets").fetchone():
            return
        rows = json.loads(SEED.read_text())
        for row in rows:
            save(db, row["asset_id"], Asset(**{key: value for key, value in row.items() if key != "asset_id"}).model_dump(), 1, "GRC")
        data.note(db, "GRC", "sample inventory loaded", "assets", count=len(rows))
