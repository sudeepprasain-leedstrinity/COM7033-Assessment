# keep a record of who performed each action and when
# prevent existing records from being edited or deleted
# use HMAC to check whether any record has been changed or removed
# store only user IDs and action details, never passwords or sensitive case information

import hashlib
import hmac
import json

from flask import current_app, g, has_request_context, request

from .db import connect
from .security import now_iso

GENESIS = "0" * 64


def _entry_hash(key: str, fields: list, prev_hash: str) -> str:
    payload = json.dumps(fields + [prev_hash], separators=(",", ":"), ensure_ascii=True)
    return hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()


def log_event(action, *, target_type=None, target_id=None, outcome="success",
              details=None, actor_id=None, actor_role=None) -> None:
    # add an event, defaulting to the currently signed-in user
    user = g.get("user") if has_request_context() else None
    if actor_id is None and user is not None:
        actor_id, actor_role = user["id"], user["role"]
    ip = request.remote_addr if has_request_context() else None
    details = (details or "")[:200]
    ts = now_iso()
    key = current_app.config["AUDIT_HMAC_KEY"]

    # save pending changes before opening another connection to avoid SQLite locking
    request_conn = g.get("db_users") if has_request_context() else None
    if request_conn is not None and request_conn.in_transaction:
        request_conn.commit()

    conn = connect("users")
    conn.isolation_level = None  # manual transaction control
    try:
        # immediate takes the write lock first so the chain cannot fork
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev = row["entry_hash"] if row else GENESIS
        fields = [ts, actor_id, actor_role, action, target_type,
                  None if target_id is None else str(target_id), outcome, ip, details]
        digest = _entry_hash(key, fields, prev)
        conn.execute(
            "INSERT INTO audit_log (ts, actor_id, actor_role, action, target_type, "
            "target_id, outcome, ip, details, prev_hash, entry_hash) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (*fields, prev, digest),
        )
        conn.execute("COMMIT")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise  # an action that cannot be audited must not go ahead
    finally:
        conn.close()


def verify_chain() -> tuple[bool, int, int | None]:
    """Return (is_valid, entries_checked, first_bad_id)."""
    key = current_app.config["AUDIT_HMAC_KEY"]
    conn = connect("users")
    try:
        prev = GENESIS
        count = 0
        for r in conn.execute("SELECT * FROM audit_log ORDER BY id ASC"):
            fields = [r["ts"], r["actor_id"], r["actor_role"], r["action"],
                      r["target_type"], r["target_id"], r["outcome"], r["ip"], r["details"]]
            expected = _entry_hash(key, fields, prev)
            if r["prev_hash"] != prev or not hmac.compare_digest(r["entry_hash"], expected):
                return False, count, r["id"]
            prev = r["entry_hash"]
            count += 1
        return True, count, None
    finally:
        conn.close()


def query_events(action_prefix="", actor_id=None, outcome="", page=1, per_page=25):
    # filtered, paginated read for the admin audit page
    where, params = [], []
    if action_prefix:
        where.append("action LIKE ? ESCAPE '\\'")
        safe = action_prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        params.append(safe + "%")
    if actor_id is not None:
        where.append("actor_id = ?")
        params.append(actor_id)
    if outcome:
        where.append("outcome = ?")
        params.append(outcome)
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    conn = connect("users")
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM audit_log {clause}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM audit_log {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, per_page, (max(page, 1) - 1) * per_page],
        ).fetchall()
        return rows, total
    finally:
        conn.close()
