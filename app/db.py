"""Both databases live here.

  SQLite (instance/users.db)   accounts, password hashes, reset tokens, audit log
  MongoDB (collection "cases") the support cases, each one a single document with its
                               conversation inside, and the text encrypted

Why two? They hold different kinds of data. Accounts and the audit log want a strict table
layout, a case with its messages fits one document better, and if either store leaks on its
own the attacker gets very little. The catch is there are no foreign keys between them, so
the code checks the link (a case's student_user_id) itself.

"""
import os
import sqlite3
from pathlib import Path

from flask import Flask, current_app, g
from pymongo import ASCENDING, MongoClient
from pymongo.collection import Collection
from pymongo.errors import PyMongoError

# table definitions, grouped by database file
SCHEMAS = {
    # users.db (SQLite)

    "users": """
    -- Every person who can sign in (students, staff and admins)

    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        student_id TEXT UNIQUE,                     -- only for students
        full_name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
        course TEXT,
        role TEXT NOT NULL CHECK (role IN ('student','staff','admin')),
        password_hash TEXT NOT NULL,                    -- Argon2id hash, never the password
        is_active INTEGER NOT NULL DEFAULT 1,         -- 0 = account switched off
        failed_logins INTEGER NOT NULL DEFAULT 0,    
        locked_until TEXT,                            -- temporary lockout expiry
        must_change_password INTEGER NOT NULL DEFAULT 0,
        session_version INTEGER NOT NULL DEFAULT 1,   -- bump it to sign the user out
        created_at TEXT NOT NULL,
        last_login_at TEXT
    );

    -- One-time "forgot password" links. Only a SHA-256 hash of the secret token
    -- is stored, so a stolen database cannot be used to take over accounts.

    CREATE TABLE IF NOT EXISTS password_resets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL REFERENCES users(id),
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used_at TEXT,                                 -- set once the link has been used
        requested_ip TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_resets_user ON password_resets(user_id);

    -- Audit log: who did what, when. Rows can be added but never changed or
    -- deleted (the triggers below enforce it). Each row also carries a hash that
    -- links it to the previous row so any tampering can be detected.

    CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        actor_id INTEGER,
        actor_role TEXT,
        action TEXT NOT NULL,
        target_type TEXT,
        target_id TEXT,
        outcome TEXT NOT NULL,
        ip TEXT,
        details TEXT,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
    """,
}


def db_path(name: str) -> Path:
    #Where a database file lives (inside the private instance folder).
    return Path(current_app.config["INSTANCE_DIR"]) / f"{name}.db"


def connect(name: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path(name), timeout=10)
    conn.row_factory = sqlite3.Row            
    conn.execute("PRAGMA foreign_keys = ON")  # enforce references inside a file
    conn.execute("PRAGMA journal_mode = WAL") # readers do not block the writer
    return conn


def get_db(name: str) -> sqlite3.Connection:
    # get this request's connection (opened on first use, reused afterwards)
    key = f"db_{name}"
    if key not in g:
        setattr(g, key, connect(name))
    return getattr(g, key)


def close_dbs(_exc=None) -> None:
    # close this request's connections when the request ends
    for name in SCHEMAS:
        conn = g.pop(f"db_{name}", None)
        if conn is not None:
            conn.close()


def init_dbs() -> None:
    
    Path(current_app.config["INSTANCE_DIR"]).mkdir(parents=True, exist_ok=True)
    for name, schema in SCHEMAS.items():
        conn = connect(name)
        conn.executescript(schema)
        conn.commit()
        conn.close()
        try:
            os.chmod(db_path(name), 0o600)
        except OSError: 
            pass


def init_app(app) -> None:
    # hook the database layer into the Flask app
    app.teardown_appcontext(close_dbs)
    with app.app_context():
        init_dbs()


# ---- MongoDB (support cases) ----
# One document in the "cases" collection looks like this:
#
#   reference "SSR-1A2B3C4D"            random public id, unique index
#   student_user_id 7                   points at users.id in SQLite
#   student_id, student_name, course    copied from the account when the case is made
#   category, priority, status          Wellbeing / Urgent / New ...
#   subject_enc, description_enc        encrypted bytes
#   assigned_staff_id / _name           none until a staff member takes it
#   is_archived, is_closed              flags used for filtering and sorting
#   submitted_at, updated_at, closed_at
#   messages [ {author_user_id, author_name, author_role, visibility, body_enc, created_at} ]


CASES_COLLECTION = "cases"

# Indexes: The unique index is also our safety net against two cases ever receiving the same random reference
INDEXES = [
    ([("reference", ASCENDING)], {"unique": True, "name": "uniq_reference"}),
    ([("student_user_id", ASCENDING)], {"name": "by_student"}),
    ([("assigned_staff_id", ASCENDING), ("status", ASCENDING)], {"name": "by_owner_status"}),
    ([("status", ASCENDING), ("updated_at", ASCENDING)], {"name": "by_status_updated"}),
]


class MongoUnavailable(RuntimeError):
    """Raised at start-up when the case database cannot be reached."""


def _make_client(config) -> MongoClient:
    if config.get("USE_MOCK_MONGO"):
        import mongomock 

        return mongomock.MongoClient()
    return MongoClient(
        config["MONGO_URI"],
        serverSelectionTimeoutMS=config["MONGO_TIMEOUT_MS"],  # fail fast, not after 30 s
        appname="student-support-system",
        retryWrites=True,
        tz_aware=True,
    )


def get_cases() -> Collection:
    # return the "cases" collection
    client = current_app.extensions["mongo_client"]
    return client[current_app.config["MONGO_DB_NAME"]][CASES_COLLECTION]


def init_mongo(app: Flask) -> None:
    
    client = _make_client(app.config)
    app.extensions["mongo_client"] = client
    try:
        client.admin.command("ping")  # fails fast if the server is not running
        coll = client[app.config["MONGO_DB_NAME"]][CASES_COLLECTION]
        for keys, options in INDEXES:
            coll.create_index(keys, **options)
    except PyMongoError as exc:
        raise MongoUnavailable(
            "Cannot reach MongoDB. Check MONGO_URI in your .env file, that the password is "
            "correct, and (for MongoDB Atlas) that your IP address is allowed under "
            "Network Access."
        ) from exc
