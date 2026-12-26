"""Signing in on the screen with a user name and a password. The same file is used in Blue and in GRC.

A password is kept only as a salted scrypt hash. A correct one opens a session for twelve hours: a random token that lives in memory,
so a restart signs everyone out. Five wrong tries in a row block that user name for a minute, whether it exists or not.
"""
import getpass
import hashlib
import hmac
import re
import secrets
import sys
import threading
import time
import unicodedata

HOURS, TRIES, WAIT, SHORTEST, LONGEST = 12, 5, 60, 12, 200
WORK = {"n": 2 ** 14, "r": 8, "p": 5}      # as OWASP advises for scrypt with 16 MB
RECORD = re.compile(r"[0-9a-f]{32}\.[0-9a-f]{64}")


class Refused(Exception):
    """`wait` is how many seconds the user name stays blocked, or 0 if the name or the password was wrong."""
    def __init__(self, wait=0, first=False):
        super().__init__("too many tries" if wait else "wrong user name or password")
        self.wait, self.first = wait, first


def username(name):
    """Dana Analyst signs in as dana.analyst. Typing the full name works too."""
    return ".".join(re.findall(r"\w+", unicodedata.normalize("NFKC", name).casefold()))


def scramble(password, salt):
    return hashlib.scrypt(unicodedata.normalize("NFKC", password).encode(), salt=salt, dklen=32, **WORK)


def protect(password):
    """What is stored instead of the password."""
    if not SHORTEST <= len(password) <= LONGEST:
        raise ValueError(f"a password has {SHORTEST} to {LONGEST} characters")
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}.{scramble(password, salt).hex()}"


def matches(password, record):
    salt, _, known = record.partition(".")
    return hmac.compare_digest(scramble(password, bytes.fromhex(salt)).hex(), known)


def ask(name):
    """A new password, typed twice, or one line of standard input when a script calls."""
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass(f"New password for {name} ({SHORTEST} characters or more): ")
    if first != getpass.getpass("The same again: "):
        raise ValueError("the two passwords differ")
    return first


NOBODY = f"{'0' * 32}.{'0' * 64}"      # checked for unknown names, so that they take as long as known ones


class SignIn:
    def __init__(self, clock=time.monotonic):
        self.clock, self.lock, self.slow = clock, threading.Lock(), threading.Lock()      # `slow`: one hash at a time, so that many tries cannot use up the memory
        self.sessions, self.wrong = {}, {}

    def enter(self, typed, password, name, record):
        """A session token for `name`, whose stored password is `record`. Both are None for an unknown user name."""
        key = username(typed)
        with self.lock:
            now = self.clock()
            self.wrong = {k: v for k, v in self.wrong.items() if v[1] > now}
            self.sessions = {k: v for k, v in self.sessions.items() if v[2] > now}
            tries, until = self.wrong.get(key, (0, 0))
            if tries >= TRIES:
                raise Refused(int(until - now) + 1)
            self.wrong[key] = tries + 1, now + WAIT      # counted before the slow check, so that tries made at the same time count too
        with self.slow:
            right = matches(password, record or NOBODY)
        if not right or not record:
            raise Refused(first=tries + 1 == TRIES)
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.wrong.pop(key, None)
            self.sessions[self.digest(token)] = name, record, self.clock() + HOURS * 3600
        return token

    @staticmethod
    def digest(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def who(self, token, stored):
        """The name behind a session. `stored(name)` is the password record of today: a changed password ends the sessions opened with the old one."""
        with self.lock:
            name, record, until = self.sessions.get(self.digest(token), (None, None, 0))
        return name if name and until > self.clock() and stored(name) == record else None

    def leave(self, token):
        with self.lock:
            self.sessions.pop(self.digest(token), None)
