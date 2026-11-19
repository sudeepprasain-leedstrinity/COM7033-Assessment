# shared security helpers for Argon2id password hashing, Fernet encryption, input cleaning
# ,session management and access control

import re
import unicodedata
from datetime import datetime, timedelta, timezone
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from flask import abort, current_app, g, redirect, session, url_for, flash, request

from .db import get_db

# handle time conversions and store timestamps in UTC ISO-8601 format

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def now_iso() -> str:
    return iso(utcnow())


# Passwords
# use Argon2id with the library's default low-memory settings
_hasher = PasswordHasher()

COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789012", "qwertyuiop12",
    "letmein12345", "welcome12345", "admin1234567", "iloveyou1234", "changeme1234",
    "passw0rd1234", "university123", "studentpass1",
}
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128  # prevents hashing-DoS with huge inputs


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """Constant-structure verification; any failure returns False."""
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# use a dummy hash to keep login response times consistent for unknown emails
DUMMY_HASH = _hasher.hash("dummy-password-for-timing-only")


def needs_rehash(stored_hash: str) -> bool:
    return _hasher.check_needs_rehash(stored_hash)


def password_problems(password: str, email: str = "", name: str = "") -> list[str]:
    # return readable password policy errors based on NIST SP 800-63B guidelines
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"Use at least {MIN_PASSWORD_LENGTH} characters.")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"Use no more than {MAX_PASSWORD_LENGTH} characters.")
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS or len(set(password)) < 5:
        problems.append("That password is too common or too repetitive.")
    local = email.split("@")[0].lower() if email else ""
    if local and len(local) >= 4 and local in lowered:
        problems.append("Do not include your email name in your password.")
    for part in re.split(r"\s+", name.lower().strip()):
        if len(part) >= 4 and part in lowered:
            problems.append("Do not include your name in your password.")
            break
    return problems


# field encryption at rest

def _fernet() -> MultiFernet:
    # use MultiFernet for encryption and decryption with key rotation support
    keys = [k.strip() for k in current_app.config["FIELD_KEYS"].split(",") if k.strip()]
    return MultiFernet([Fernet(k) for k in keys])


def encrypt_text(plain: str) -> bytes:
    return _fernet().encrypt(plain.encode("utf-8"))


def decrypt_text(token: bytes) -> str:
    # return decrypted text or a safe placeholder if the key is wrong or data is tampered with
    try:
        return _fernet().decrypt(bytes(token)).decode("utf-8")
    except (InvalidToken, TypeError, ValueError):
        current_app.logger.error("Decryption failed for a stored field")
        return "[content unavailable]"


# Input cleaning
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean_text(value: str | None) -> str:
    # normalise unicode, remove control characters and trim whitespace; Jinja handles output escaping
    if value is None:
        return ""
    value = unicodedata.normalize("NFC", value)
    value = _CONTROL.sub("", value)
    return value.replace("\r\n", "\n").strip()


# Sessions and access control

def load_current_user():
    # reload the user from the database on every request so account changes take effect immediately
    g.user = None
    uid = session.get("user_id")
    if uid is None:
        return
    row = get_db("users").execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    # idle timeout
    last = session.get("last_seen")
    idle_limit = timedelta(minutes=current_app.config["IDLE_TIMEOUT_MINUTES"])
    expired = False
    if last:
        try:
            expired = utcnow() - datetime.fromisoformat(last) > idle_limit
        except ValueError:
            expired = True
    if (
        row is None
        or not row["is_active"]
        or row["session_version"] != session.get("session_version")
        or expired
    ):
        session.clear()
        return
    session["last_seen"] = now_iso()
    g.user = row


def start_session(user) -> None:
    # clear old session data before logging in the user to prevent session fixation
    session.clear()
    session.permanent = False
    session["user_id"] = user["id"]
    session["session_version"] = user["session_version"]
    session["last_seen"] = now_iso()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("auth.login", next=request.path))
        # require admin-reset users to change their password before continuing
        if g.user["must_change_password"] and request.endpoint not in (
            "auth.change_password", "auth.logout",
        ):
            return redirect(url_for("auth.change_password"))
        return view(*args, **kwargs)

    return wrapped


def role_required(*roles):
    # only allow the specified roles to access this view

    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                from .audit import log_event  # local import avoids a cycle

                log_event("access.denied", target_type="route", target_id=request.path,
                          outcome="denied")
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator
