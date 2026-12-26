"""Backups, the end of logins, and refused access."""
import os
import sqlite3
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from grc import backup, db, load_mock, people
from grc.api import app
from grc.team import FINDING_ROUTE, MAX_BODY, ROUTE

from .test_base import BLUE, RED, Base, bearer


class Backups(Base):
    def log(self):
        return self.get("activity").json()

    def test_a_restore_brings_back_everything_but_old_logins(self):
        list(load_mock.send(self.c))
        old, gone = people.add("Kim Fox", "analyst"), people.add("Lee Ash", "ciso")
        saved = backup.make()["file"]
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        new = people.renew("Kim Fox")
        people.disable("Lee Ash")
        people.add("New Person", "auditor")
        self.put("staff-wiki", self.change(purpose="Written after the copy"))
        before = self.log()["total"]
        got = backup.restore(saved)
        self.assertNotEqual(self.asset()["purpose"], "Written after the copy")
        self.assertEqual(len(self.get("findings").json()), 1)
        self.assertEqual([self.c.get("/api/v1/me", headers=bearer(t)).status_code for t in (old, gone, new)], [401, 401, 200])
        self.assertIn("New Person", [p["name"] for p in self.rows("SELECT name FROM people")])
        entry = next(e for e in self.log()["entries"] if e["what"] == "backup restored")
        self.assertEqual((self.log()["intact"], entry["details"]["replaced"]["entries"]), (True, before))
        backup.restore(got["replaced"]["file"])      # and back again
        self.assertEqual(self.asset()["purpose"], "Written after the copy")
        self.assertEqual(list(Path(os.environ["GRC_DB"]).parent.glob("*.part")), [])

    def rows(self, sql):
        with db.reading() as d:
            return [dict(r) for r in d.execute(sql)]

    def test_bad_copies_are_refused_and_change_nothing(self):
        saved = backup.make()["file"]
        whole, folder, total = saved.read_bytes(), saved.parent, self.log()["total"]
        (folder / "cut.db").write_bytes(whole[:len(whole) // 2])
        (folder / "text.db").write_text("not a database" * 100)
        sqlite3.connect(folder / "other.db").execute("CREATE TABLE x (y)")
        forged = folder / "forged.db"
        forged.write_bytes(whole)
        with sqlite3.connect(forged) as d:
            d.execute("DROP TRIGGER activity_no_change")
            d.execute("UPDATE activity SET who = 'Somebody else' WHERE n = 2")
        for name in ("cut.db", "text.db", "other.db", "forged.db", "missing.db"):
            with self.assertRaises(ValueError, msg=name):
                backup.restore(folder / name)
        self.assertEqual(self.log()["total"], total)

    def test_a_damaged_database_can_be_replaced(self):
        saved, live = backup.make()["file"], Path(os.environ["GRC_DB"])
        live.write_bytes(b"broken" * 1000)
        got = backup.restore(saved)
        self.assertEqual((got["logins_kept"], got["replaced"]["file"].read_bytes()[:6], self.get("me").status_code), (False, b"broken", 200))

    def test_a_failure_half_way_changes_nothing(self):
        saved = backup.make()["file"]
        self.put("staff-wiki", self.change(purpose="Kept"))
        with patch("grc.db.shape", side_effect=RuntimeError), self.assertRaises(RuntimeError):
            backup.restore(saved)
        self.assertEqual((self.asset()["purpose"], self.log()["intact"]), ("Kept", True))

    def test_the_start_makes_one_copy_a_day_and_survives_a_full_disk(self):
        names = lambda: [f.name for f in backup.copies()]      # noqa: E731
        self.assertEqual(names(), [])      # a new, empty database needs none
        for _ in range(2):
            with TestClient(app):
                pass
        self.assertEqual(len(names()), 1)
        self.assertEqual(self.log()["backup"]["name"], names()[0])
        os.utime(backup.copies()[0], (0, 0))
        with patch("grc.backup.make", side_effect=OSError("no space left")), TestClient(app) as c:
            self.assertEqual(c.get("/health").status_code, 200)
        self.assertEqual(self.get("activity?find=backup failed").json()["matching"], 1)
        for i in range(20):
            (backup.folder() / f"grc-2020{i:02}-daily.db").write_bytes(b"")
        (backup.folder() / "grc-2019-manual.db").write_bytes(b"")
        with TestClient(app):
            pass
        self.assertEqual(sum(n.endswith("-daily.db") for n in names()), backup.KEEP)
        self.assertIn("grc-2019-manual.db", names())


class Expiry(Base):
    def test_a_password_opens_a_session(self):
        enter = lambda u, w: self.c.post("/api/v1/login", json={"username": u, "password": w})
        people.add("Kim Fox", "analyst")
        self.assertEqual(enter("kim.fox", "correct horse").status_code, 401)      # no password yet
        self.assertEqual(people.set_password("kim fox", "correct horse"), "kim.fox")
        self.assertNotIn(b"correct horse", Path(os.environ["GRC_DB"]).read_bytes())
        h = bearer(enter("Kim Fox", "correct horse").json()["token"])
        self.assertEqual([self.c.get("/api/v1/me", headers=h).json()[k] for k in ("name", "role")], ["Kim Fox", "analyst"])
        self.assertEqual(self.c.get("/api/v1/activity", headers=h).status_code, 403)      # the role counts as with a token
        self.assertEqual(enter("kim.fox", "wrong").json(), enter("nobody", "wrong").json())
        other = bearer(enter("kim.fox", "correct horse").json()["token"])
        self.c.post("/api/v1/logout", headers=other)
        self.assertEqual([self.c.get("/api/v1/me", headers=x).status_code for x in (h, other)], [200, 401])
        people.set_password("Kim Fox", "a new password")
        self.assertEqual(self.c.get("/api/v1/me", headers=h).status_code, 401)      # the old password's session is over
        h = bearer(enter("kim.fox", "a new password").json()["token"])
        people.disable("Kim Fox")
        self.assertEqual((self.c.get("/api/v1/me", headers=h).status_code, enter("kim.fox", "a new password").status_code), (401, 401))
        people.add("Kim-Fox", "ciso")
        for name, password in (("Kim-Fox", "long enough pw"), ("Test ciso", "short"), ("Nobody", "long enough pw")):
            self.assertRaises(ValueError, people.set_password, name, password)
        for _ in range(5):
            self.assertEqual(enter("test.ciso", "wrong").status_code, 401)
        r = enter("test.ciso", "wrong")
        self.assertEqual((r.status_code, int(r.headers["Retry-After"]) > 0), (429, True))

    def test_a_token_ends_and_a_new_one_works(self):
        token = people.add("Kim Fox", "analyst", 1)
        self.assertEqual(self.c.get("/api/v1/me", headers=bearer(token)).status_code, 200)
        self.assertIn("stops working", self.c.get("/api/v1/work", headers=bearer(token)).text)
        self.assertNotIn("stops working", self.get("work", "analyst").text)
        with db.changing() as d:
            d.execute("UPDATE people SET expires_at = '2020-01-01T00:00:00.000000Z' WHERE name = 'Kim Fox'")
        r = self.c.get("/api/v1/me", headers=bearer(token))
        self.assertEqual((r.status_code, "expired" in r.json()["detail"]), (401, True))
        self.assertEqual(self.c.get("/api/v1/me", headers=bearer(people.renew("Kim Fox", "30"))).status_code, 200)
        for days in (0, 366, "x", "-1", "1.5"):
            with self.assertRaises(ValueError):
                people.renew("Kim Fox", days)

    def test_an_older_database_gets_end_dates_once(self):
        with db.reading() as d:
            d.execute("ALTER TABLE people DROP COLUMN expires_at")
        db.prepare()
        db.prepare()
        self.assertEqual(self.get("me").status_code, 200)
        self.assertEqual(self.get("activity?find=older logins").json()["matching"], 1)


class Refused(Base):
    def test_attempts_are_counted_without_filling_the_log(self):
        people.disable("Test analyst")
        before = self.get("activity").json()["total"]
        for _ in range(5):
            self.c.get("/api/v1/me", headers=bearer("secret-guess"))
            self.c.post(ROUTE, content=b"{}", headers=bearer("secret-guess"))
        self.c.get("/api/v1/me")      # nothing was tried
        self.get("me", "analyst")
        self.c.post(ROUTE, content=b"{}", headers=bearer(RED))
        self.c.post(FINDING_ROUTE, content=b"x" * (MAX_BODY + 1), headers=bearer(RED))
        log = self.get("activity").json()
        self.assertEqual({(r["who"], r["reason"]): r["count"] for r in log["refused"]}, {("Somebody", "unknown token"): 5, ("Somebody as Blue Team", "unknown token"): 5, ("Test analyst", "login is disabled"): 1,
                                                                                       ("Somebody as Blue Team", "wrong route"): 1, ("Red Team", "message too large"): 1})
        self.assertEqual((log["total"] - before, log["intact"]), (5, True))
        self.assertNotIn("secret-guess", self.get("activity").text)
        self.assertNotIn(b"secret-guess", Path(os.environ["GRC_DB"]).read_bytes())

    def test_a_locked_database_still_gives_a_clear_refusal(self):
        with patch("grc.db.changing", side_effect=sqlite3.OperationalError("locked")):
            self.assertEqual(self.c.get("/api/v1/me", headers=bearer("x")).status_code, 401)
        self.assertEqual(self.post(ROUTE, "incident-r1.json", BLUE).status_code, 201)


if __name__ == "__main__":
    unittest.main()
