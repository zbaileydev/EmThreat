'''
auth.py

Users, roles and sessions for team server mode (``emthreat serve``, or
``emthreat gui --auth``). On a laptop the GUI listens on 127.0.0.1 and needs
no login; once it is shared, everyone signs in and their role decides what
they may do:

- viewer: read everything, export, generate hunts and briefs,
- analyst: also triage, label paths, edit stacks and views, fetch feeds,
- admin: also manage feed keys and users.

Users live in the history database, so the team shares them with the
history and the triage. Passwords are stored as PBKDF2-SHA256 hashes.
Sessions are signed cookies (HMAC-SHA256) with a secret kept in
``secret.key`` in the EmThreat folder (or EMTHREAT_SECRET); changing a
user's password or role ends their sessions.
'''
import base64
import hashlib
import hmac
import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path

ROLES = ("viewer", "analyst", "admin")
ITERATIONS = 600_000
SESSION_HOURS = 12
COOKIE = "emthreat_session"
MIN_PASSWORD = 10
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}")

SCHEMA = '''
CREATE TABLE IF NOT EXISTS users (
    name       TEXT PRIMARY KEY,
    role       TEXT NOT NULL,
    pw_hash    TEXT NOT NULL,
    created_at TEXT NOT NULL
);
'''


class AuthError(ValueError):
    pass


def hash_password(password, salt=None, iterations=ITERATIONS):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def check_password(password, stored):
    try:
        algo, iterations, salt, digest = stored.split("$")[:4]
        if algo != "pbkdf2_sha256":
            return False
        expected = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt),
                                       int(iterations))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(expected.hex(), digest)


def role_at_least(role, needed):
    return ROLES.index(role) >= ROLES.index(needed)


def load_secret(home):
    if os.environ.get("EMTHREAT_SECRET"):
        return os.environ["EMTHREAT_SECRET"].encode("utf-8")
    path = Path(home) / "secret.key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secrets.token_hex(32))
    return path.read_text().strip().encode("utf-8")


class Users:
    def __init__(self, db, secret=b""):
        self.db = db
        self.secret = secret
        self.db.executescript(SCHEMA)
        self.db.commit()
        self._failures = {}

    def count(self):
        return self.db.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def list(self):
        return [{"name": n, "role": r, "created_at": c} for n, r, c in
                self.db.execute("SELECT name, role, created_at FROM users ORDER BY name")]

    def get(self, name):
        row = self.db.execute("SELECT name, role, pw_hash FROM users WHERE name = ?", (name,)).fetchone()
        return {"name": row[0], "role": row[1], "pw_hash": row[2]} if row else None

    def add(self, name, password, role="analyst"):
        if not _NAME.fullmatch(name or ""):
            raise AuthError("user names are 1-64 letters, digits and . _ @ -")
        if role not in ROLES:
            raise AuthError(f"role must be one of {', '.join(ROLES)}")
        _check_password(password)
        if self.get(name):
            raise AuthError(f"user {name} already exists")
        self.db.execute("INSERT INTO users (name, role, pw_hash, created_at) VALUES (?, ?, ?, ?)",
                        (name, role, hash_password(password),
                         datetime.now(timezone.utc).replace(microsecond=0).isoformat()))
        self.db.commit()

    def set_password(self, name, password):
        _check_password(password)
        self._require(name)
        self.db.execute("UPDATE users SET pw_hash = ? WHERE name = ?", (hash_password(password), name))
        self.db.commit()

    def set_role(self, name, role):
        if role not in ROLES:
            raise AuthError(f"role must be one of {', '.join(ROLES)}")
        self._require(name)
        if role != "admin" and self._is_last_admin(name):
            raise AuthError("cannot demote the last admin")
        # Re-hash so the user's existing sessions stop working.
        user = self.get(name)
        self.db.execute("UPDATE users SET role = ?, pw_hash = ? WHERE name = ?",
                        (role, _rotate(user["pw_hash"]), name))
        self.db.commit()

    def remove(self, name):
        self._require(name)
        if self._is_last_admin(name):
            raise AuthError("cannot remove the last admin")
        self.db.execute("DELETE FROM users WHERE name = ?", (name,))
        self.db.commit()

    def _require(self, name):
        if not self.get(name):
            raise AuthError(f"no user named {name}")

    def _is_last_admin(self, name):
        user = self.get(name)
        admins = self.db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
        return user and user["role"] == "admin" and admins <= 1

    # ---- login and sessions --------------------------------------------------

    def login(self, name, password, client="", now=None):
        '''Returns a session token, or raises AuthError. Slows down repeated failures.'''
        now = now or time.time()
        key = (client, name)
        failures, until = self._failures.get(key, (0, 0))
        if until > now:
            raise AuthError(f"too many failed sign-ins; try again in {int(until - now) + 1} s")
        user = self.get(name)
        if not user or not check_password(password, user["pw_hash"]):
            failures += 1
            self._failures[key] = (failures, now + 30 if failures >= 5 else 0)
            raise AuthError("wrong user name or password")
        self._failures.pop(key, None)
        return self.token(user, now)

    def token(self, user, now=None):
        expires = int((now or time.time()) + SESSION_HOURS * 3600)
        body = f"{user['name']}|{expires}|{_fingerprint(user['pw_hash'])}"
        sig = hmac.new(self.secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
        return base64.urlsafe_b64encode(f"{body}|{sig}".encode("utf-8")).decode("ascii")

    def session(self, token, now=None):
        '''Returns {"name", "role"} for a valid token, else None.'''
        if not token:
            return None
        try:
            name, expires, finger, sig = base64.urlsafe_b64decode(token.encode("ascii")).decode(
                "utf-8").rsplit("|", 3)
            expires = int(expires)
        except (ValueError, UnicodeDecodeError):
            return None
        body = f"{name}|{expires}|{finger}"
        good = hmac.new(self.secret, body.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(good, sig) or expires < (now or time.time()):
            return None
        user = self.get(name)
        if not user or not hmac.compare_digest(_fingerprint(user["pw_hash"]), finger):
            return None
        return {"name": user["name"], "role": user["role"]}


def _fingerprint(pw_hash):
    return hashlib.sha256(pw_hash.encode("utf-8")).hexdigest()[:16]


def _rotate(pw_hash):
    # Same password hash plus a random marker: the session fingerprint changes,
    # so sessions signed before a role change stop working.
    algo, iterations, salt, digest = pw_hash.split("$")[:4]
    return f"{algo}${iterations}${salt}${digest}${secrets.token_hex(4)}"


def _check_password(password):
    if not password or len(password) < MIN_PASSWORD:
        raise AuthError(f"passwords need at least {MIN_PASSWORD} characters")
