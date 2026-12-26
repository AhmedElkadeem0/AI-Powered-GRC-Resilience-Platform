"""Who may sign in and what each role may do. The name in the activity log comes from the token and is never typed.

  python3 -m grc.people add "Full Name" ciso     add someone and show their token once
  python3 -m grc.people renew "Full Name"        replace a lost token
  python3 -m grc.people disable "Full Name"      stop someone signing in
  python3 -m grc.people list

Roles: admin, analyst, ciso, auditor. Changes work at once, without a restart.
Use invented names: this platform holds synthetic data only.
"""
import hashlib
import re
import secrets
import sys
import unicodedata

from . import db as data
from .team import now

# Only rights that exist today. Later steps add theirs here.
ROLES = {
    "admin": ("Administrator", "Keeps the asset inventory", {"edit_assets", "read_activity"}),
    "analyst": ("GRC analyst", "Adds regulations, reviews mappings, keeps the risk register and runs the response to incidents", {"add_documents", "review_mappings", "edit_risks", "edit_continuity"}),
    "ciso": ("CISO", "Oversees risk, signs risk acceptances and exceptions, and decides conflicts between regulations", {"read_activity", "review_mappings", "decide_conflicts", "edit_risks", "choose_method", "sign_decisions", "edit_continuity"}),
    "auditor": ("Auditor", "Reads everything and changes nothing", {"read_activity"}),
}
NAME = re.compile(r"[^\W_][\w .'-]{0,59}")
RESERVED = {"grc", "red team", "blue team", "command line"}      # names the platform writes in the log itself


def digest(token):
    # The tokens are 32 random bytes, so a fast hash cannot be guessed back. Passwords people choose would need a slow one.
    return hashlib.sha256(token.encode()).hexdigest()


def clean(name):
    name = " ".join(unicodedata.normalize("NFKC", name).split())
    if not NAME.fullmatch(name):
        raise ValueError("a name has 1 to 60 letters, digits, spaces, or . ' -")
    if name.casefold() in RESERVED:
        raise ValueError(f"{name!r} is a name the platform uses itself")
    return name


def find(db, name):
    # SQLite's NOCASE knows only ASCII letters, so compare here.
    return next((row for row in db.execute("SELECT * FROM people") if row["name"].casefold() == clean(name).casefold()), None)


def add(name, role):
    name, token = clean(name), secrets.token_urlsafe(32)
    if role not in ROLES:
        raise ValueError(f"the role must be one of {', '.join(ROLES)}")
    with data.changing() as db:
        if find(db, name):
            raise ValueError(f"{name} already exists. Names are never reused, so that the log stays clear")
        db.execute("INSERT INTO people VALUES (?, ?, ?, ?, NULL)", (name, role, digest(token), now()))
        data.note(db, "Command line", "login added", name, role=role)
    return token


def existing(db, name):
    row = find(db, name)
    if not row:
        raise ValueError(f"there is no login for {name}")
    if row["disabled_at"]:
        raise ValueError(f"{row['name']} is disabled")
    return row["name"]


def renew(name):
    token = secrets.token_urlsafe(32)
    with data.changing() as db:
        name = existing(db, name)
        db.execute("UPDATE people SET mark = ? WHERE name = ?", (digest(token), name))
        data.note(db, "Command line", "login token replaced", name)
    return token


def disable(name):
    with data.changing() as db:
        name = existing(db, name)
        db.execute("UPDATE people SET disabled_at = ? WHERE name = ?", (now(), name))
        data.note(db, "Command line", "login disabled", name)


def who(token):
    """The person this token belongs to, or None. The lookup uses a hash, so its timing reveals nothing useful."""
    with data.reading() as db:
        row = db.execute("SELECT name, role FROM people WHERE mark = ? AND disabled_at IS NULL", (digest(token),)).fetchone()
    if row:
        title, duty, rights = ROLES[row["role"]]
        return {"name": row["name"], "role": row["role"], "title": title, "duty": duty, "rights": sorted(rights)}


def main(args):
    data.prepare()
    try:
        match args:
            case ["add", name, role]:
                token = add(name, role)
            case ["renew", name]:
                token = renew(name)
            case ["disable", name]:
                disable(name)
                return print(f"{clean(name)} can no longer sign in.")
            case ["list"]:
                with data.reading() as db:
                    for row in db.execute("SELECT * FROM people ORDER BY name"):
                        print(f"{row['name']:<30} {row['role']:<8} {'disabled' if row['disabled_at'] else 'active'}")
                return
            case _:
                raise SystemExit(__doc__)
    except ValueError as error:
        raise SystemExit(f"Nothing changed: {error}.")
    print(f"Token for {clean(name)}, shown only this once:\n\n  {token}\n\nGive it to them privately.")


if __name__ == "__main__":
    main(sys.argv[1:])
