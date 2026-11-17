"""Settings.

Secret keys come from environment variables (or the .env file). If they are missing, which is
fine on your own machine, we generate them once and keep them in the instance/ folder.
That folder is in .gitignore so the keys never reach GitHub.
"""
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet
from dotenv import load_dotenv

# Read settings (MONGO_URI, keys ...) from a local .env file if there is one.
# .env is listed in .gitignore, so credentials are never uploaded to GitHub.
load_dotenv(Path(__file__).resolve().parent.parent / ".env")


def _load_secret(instance_path: Path, env_name: str, generator) -> str:
    """Return a secret from the environment, else from instance/<name>, else create it."""
    value = os.environ.get(env_name)
    if value:
        return value
    instance_path.mkdir(parents=True, exist_ok=True)
    key_file = instance_path / f"{env_name.lower()}.key"
    if key_file.exists():
        return key_file.read_text().strip()
    value = generator()
    key_file.write_text(value)
    os.chmod(key_file, 0o600)  # owner read/write only
    return value


class Config:
    """Secure defaults; overridden via the `test_config` argument or environment."""

    BASE_DIR = Path(__file__).resolve().parent.parent
    INSTANCE_DIR = Path(os.environ.get("INSTANCE_DIR", BASE_DIR / "instance"))

    # Session / cookie hardening
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    SESSION_COOKIE_NAME = "ssms_session"
    IDLE_TIMEOUT_MINUTES = 30

    # Input size cap
    MAX_CONTENT_LENGTH = 64 * 1024

    # MongoDB holds the support cases (SQLite holds users + audit log; see app/db.py).
    # Put the full connection string in .env, e.g. for MongoDB Atlas:
    #   MONGO_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority
    MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017")
    MONGO_DB_NAME = os.environ.get("MONGO_DB_NAME", "student_support")
    MONGO_TIMEOUT_MS = int(os.environ.get("MONGO_TIMEOUT_MS", "3000"))
    # The automated tests switch this on through test_config (in-memory imitation). It is
    # deliberately NOT readable from the environment, so the real app always uses real MongoDB.
    USE_MOCK_MONGO = False

    # CSRF
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600

    # Account lockout
    MAX_FAILED_LOGINS = 5
    LOCKOUT_MINUTES = 15

    # Rate limiting. Memory storage is fine for one process; use Redis in production.
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")

    # "Forgot password" links stay valid for this many minutes, and work only once.
    RESET_TOKEN_MINUTES = 30

    # Public address of the site, used to build the link in reset emails. Set this in
    # production (e.g. https://support.example.ac.uk); if empty the request's own host
    # is used, which is fine for development only.
    APP_BASE_URL = os.environ.get("APP_BASE_URL", "").rstrip("/")

    # Outgoing email. Leave MAIL_SERVER empty for development (emails are printed to
    # the console instead of being sent - see reset.py).
    MAIL_SERVER = os.environ.get("MAIL_SERVER", "")
    MAIL_PORT = int(os.environ.get("MAIL_PORT", "587"))
    MAIL_USE_TLS = os.environ.get("MAIL_USE_TLS", "1") == "1"
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
    MAIL_FROM = os.environ.get("MAIL_FROM", "Student Support <no-reply@localhost>")

    # Optional allow-list of student email domains, comma separated. Empty = any.
    STUDENT_EMAIL_DOMAINS = [
        d.strip().lower()
        for d in os.environ.get("STUDENT_EMAIL_DOMAINS", "").split(",")
        if d.strip()
    ]

    TESTING = False
    DEBUG = False

    PAGE_SIZE = 20

    @classmethod
    def load_secrets(cls, app_config: dict) -> None:
        """Fill in SECRET_KEY, FIELD_KEYS and AUDIT_HMAC_KEY if not supplied."""
        inst = Path(app_config["INSTANCE_DIR"])
        # NOTE: Flask pre-defines SECRET_KEY as None, so setdefault() would silently
        # leave it unset; test for a falsy value instead.
        if not app_config.get("SECRET_KEY"):
            app_config["SECRET_KEY"] = _load_secret(
                inst, "SECRET_KEY", lambda: secrets.token_hex(32))
        # Comma-separated Fernet keys: first encrypts, all can decrypt (key rotation).
        if not app_config.get("FIELD_KEYS"):
            app_config["FIELD_KEYS"] = _load_secret(
                inst, "FIELD_KEYS", lambda: Fernet.generate_key().decode())
        if not app_config.get("AUDIT_HMAC_KEY"):
            app_config["AUDIT_HMAC_KEY"] = _load_secret(
                inst, "AUDIT_HMAC_KEY", lambda: secrets.token_hex(32))
