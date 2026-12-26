"""Who may sign in and what each role may do. The name in the activity log comes from the login and is never typed.

  python3 -m grc.people add "Full Name" ciso [days]     add someone. The token it shows is for scripts
  python3 -m grc.people password "Full Name"            set the password for the screen. "Dana Reed" signs in as dana.reed
  python3 -m grc.people renew "Full Name" [days]        give a new token and a new end date
  python3 -m grc.people disable "Full Name"             stop someone signing in
  python3 -m grc.people list

A login works for 90 days unless you give another number, at most 365.
Roles: admin, analyst, ciso, auditor. Changes work at once, without a restart.
Use invented names: this platform holds synthetic data only.
"""
import hashlib
import re
import secrets
import sys
import unicodedata

from . import db as data
from . import signin
from .team import now

# Only rights that exist today. Later steps add theirs here.
ROLES = {
    "admin": ("Administrator", "Keeps the asset inventory", {"edit_assets", "read_activity"}),
    "analyst": ("GRC analyst", "Adds regulations, reviews mappings, keeps the risk register and runs the response to incidents", {"add_documents", "review_mappings", "edit_risks", "edit_continuity", "add_evidence"}),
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


def length(days):
    if not str(days).isdecimal() or not 1 <= int(days) <= 365:
        raise ValueError("a token works for 1 to 365 days")
    return data.soon(int(days))


def add(name, role, days=data.DAYS):
    until = length(days)
    name, token = clean(name), secrets.token_urlsafe(32)
    if role not in ROLES:
        raise ValueError(f"the role must be one of {', '.join(ROLES)}")
    with data.changing() as db:
        if find(db, name):
            raise ValueError(f"{name} already exists. Names are never reused, so that the log stays clear")
        db.execute("INSERT INTO people (name, role, mark, added_at, expires_at) VALUES (?, ?, ?, ?, ?)", (name, role, digest(token), now(), until))
        data.note(db, "Command line", "login added", name, role=role, until=until)
    return token


def existing(db, name):
    row = find(db, name)
    if not row:
        raise ValueError(f"there is no login for {name}")
    if row["disabled_at"]:
        raise ValueError(f"{row['name']} is disabled")
    return row["name"]


def renew(name, days=data.DAYS):
    until, token = length(days), secrets.token_urlsafe(32)
    with data.changing() as db:
        name = existing(db, name)
        db.execute("UPDATE people SET mark = ?, expires_at = ? WHERE name = ?", (digest(token), until, name))
        data.note(db, "Command line", "login token replaced", name, until=until)
    return token


def by_username(db, typed):
    return next((row for row in db.execute("SELECT * FROM people") if signin.username(row["name"]) == signin.username(typed)), None)


def set_password(name, password):
    """Returns the name they sign in with. Sessions opened with the old password end at once."""
    record = signin.protect(password)
    with data.changing() as db:
        name = existing(db, name)
        if sum(signin.username(r["name"]) == signin.username(name) for r in db.execute("SELECT name FROM people")) > 1:
            raise ValueError(f"somebody else already signs in as {signin.username(name)}")
        db.execute("UPDATE people SET secret = ? WHERE name = ?", (record, name))
        data.note(db, "Command line", "password set", name)
    return signin.username(name)


def secret(name):
    with data.reading() as db:
        row = db.execute("SELECT secret FROM people WHERE name = ?", (name,)).fetchone()
    return row and row["secret"]


def login(username):
    """(name, password record) of a user name, or (None, None)."""
    with data.reading() as db:
        row = by_username(db, username)
    return (row["name"], row["secret"]) if row and row["secret"] else (None, None)


def disable(name):
    with data.changing() as db:
        name = existing(db, name)
        db.execute("UPDATE people SET disabled_at = ? WHERE name = ?", (now(), name))
        data.note(db, "Command line", "login disabled", name)


def who(token):
    """The person this token belongs to, and otherwise whose it was and why it is refused. The lookup uses a hash, so its timing reveals nothing useful."""
    with data.reading() as db:
        row = db.execute("SELECT * FROM people WHERE mark = ?", (digest(token),)).fetchone()
    return judge(row, "token")


def named(name):
    """The same for somebody who signed in with a password."""
    with data.reading() as db:
        return judge(db.execute("SELECT * FROM people WHERE name = ?", (name,)).fetchone(), "login")


def judge(row, what):
    if not row:
        return None, ("Somebody", "unknown token")
    if row["disabled_at"]:
        return None, (row["name"], "login is disabled")
    if (row["expires_at"] or "") <= now():
        return None, (row["name"], f"{what} has expired")
    title, duty, rights = ROLES[row["role"]]
    return {"name": row["name"], "role": row["role"], "title": title, "duty": duty, "rights": sorted(rights), "expires_at": row["expires_at"]}, None


def main(args):
    data.prepare()
    try:
        match args:
            case ["add", name, role, *days] if len(days) < 2:
                token = add(name, role, *days)
            case ["renew", name, *days] if len(days) < 2:
                token = renew(name, *days)
            case ["password", name]:
                return print(f"Saved. The user name is {set_password(name, signin.ask(clean(name)))}.")
            case ["disable", name]:
                disable(name)
                return print(f"{clean(name)} can no longer sign in.")
            case ["list"]:
                with data.reading() as db:
                    for row in db.execute("SELECT * FROM people ORDER BY name"):
                        print(f"{row['name']:<30} {row['role']:<8} {'disabled' if row['disabled_at'] else 'expired' if (row['expires_at'] or '') <= now() else 'until ' + row['expires_at'][:10]}")
                return
            case _:
                raise SystemExit(__doc__)
    except ValueError as error:
        raise SystemExit(f"Nothing changed: {error}.")
    print(f"Token for {clean(name)}, shown only this once:\n\n  {token}\n\nIt is for scripts. The screen asks for a password: python3 -m grc.people password \"{clean(name)}\"")


if __name__ == "__main__":
    main(sys.argv[1:])
