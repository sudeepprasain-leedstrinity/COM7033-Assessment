# test that reset links are secret, single-use and expire quickly
# make sure the response does not reveal whether an email address has an account

import re
from datetime import timedelta

from app.db import get_db
from app.audit import query_events
from app.security import iso, utcnow
from tests.conftest import PASSWORD, login, require_module

NEW_PASSWORD = "a completely new passphrase"


def outbox(app):
    """Emails 'sent' in development mode (no SMTP server configured)."""
    return app.extensions.get("dev_outbox", [])


def request_reset(client, email):
    return client.post("/forgot-password", data={"email": email})


def latest_token(app):
    """Pull the secret token out of the most recent reset email."""
    return re.search(r"/reset-password/([\w-]+)", outbox(app)[-1]["body"]).group(1)


def user_row(app, email):
    with app.app_context():
        return get_db("users").execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


def test_forgot_password_page_and_login_link(client):
    assert b"Forgot your password?" in client.get("/login").data
    assert client.get("/forgot-password").status_code == 200


def test_request_sends_email_with_link(app, client, users):
    r = request_reset(client, "alice@uni.test")
    assert r.status_code == 302                       # back to login with a message
    assert len(outbox(app)) == 1
    mail = outbox(app)[0]
    assert mail["to"] == "alice@uni.test" and "/reset-password/" in mail["body"]


def test_same_response_for_known_and_unknown_email(app, client, users):
    """No account enumeration: the visitor sees the identical message either way."""
    known = request_reset(client, "alice@uni.test")
    unknown = request_reset(client, "nobody@uni.test")
    assert known.status_code == unknown.status_code == 302
    page1 = client.get("/login").data
    assert b"If an account exists" in page1
    assert len(outbox(app)) == 1                      # only the real account got an email


def test_token_is_stored_hashed_not_plain(app, client, users):
    request_reset(client, "alice@uni.test")
    token = latest_token(app)
    with app.app_context():
        stored = [r["token_hash"] for r in get_db("users").execute("SELECT * FROM password_resets")]
    assert token not in stored and len(stored) == 1 and len(stored[0]) == 64


def test_full_reset_flow_changes_password(app, client, users):
    request_reset(client, "alice@uni.test")
    token = latest_token(app)
    assert client.get(f"/reset-password/{token}").status_code == 200
    r = client.post(f"/reset-password/{token}",
                    data={"new_password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    assert r.status_code == 302
    assert login(app.test_client(), "alice@uni.test", PASSWORD).status_code == 401   # old fails
    assert login(app.test_client(), "alice@uni.test", NEW_PASSWORD).status_code == 302


def test_token_works_only_once(app, client, users):
    request_reset(client, "alice@uni.test")
    token = latest_token(app)
    client.post(f"/reset-password/{token}", data={"new_password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    again = client.post(f"/reset-password/{token}",
                        data={"new_password": "another new passphrase", "confirm": "another new passphrase"})
    assert again.status_code == 302 and "/forgot-password" in again.headers["Location"]
    assert login(app.test_client(), "alice@uni.test", NEW_PASSWORD).status_code == 302


def test_expired_token_rejected(app, client, users):
    request_reset(client, "alice@uni.test")
    token = latest_token(app)
    with app.app_context():
        db = get_db("users")
        db.execute("UPDATE password_resets SET expires_at = ?", (iso(utcnow() - timedelta(minutes=1)),))
        db.commit()
    r = client.get(f"/reset-password/{token}")
    assert r.status_code == 302 and "/forgot-password" in r.headers["Location"]


def test_garbage_and_oversized_tokens_rejected(client):
    for bad in ("not-a-real-token", "A" * 500, "..%2F..%2Fetc"):
        assert client.get(f"/reset-password/{bad}").status_code in (302, 404)


def test_new_request_cancels_older_link(app, client, users):
    request_reset(client, "alice@uni.test")
    first = latest_token(app)
    request_reset(client, "alice@uni.test")
    second = latest_token(app)
    assert first != second
    r = client.get(f"/reset-password/{first}")
    assert r.status_code == 302                        # old link dead
    assert client.get(f"/reset-password/{second}").status_code == 200


def test_weak_new_password_rejected_and_token_kept(app, client, users):
    request_reset(client, "alice@uni.test")
    token = latest_token(app)
    r = client.post(f"/reset-password/{token}", data={"new_password": "short", "confirm": "short"})
    assert r.status_code == 400
    assert client.get(f"/reset-password/{token}").status_code == 200   # still usable


def test_mismatched_confirmation_rejected(app, client, users):
    request_reset(client, "alice@uni.test")
    token = latest_token(app)
    r = client.post(f"/reset-password/{token}",
                    data={"new_password": NEW_PASSWORD, "confirm": "something else entirely"})
    assert r.status_code == 400


def test_reset_signs_out_existing_sessions_and_clears_lockout(app, users):
    require_module("student")
    victim_session = app.test_client()
    login(victim_session, "alice@uni.test")
    assert victim_session.get("/student/").status_code == 200
    for _ in range(5):                                           # lock the account
        login(app.test_client(), "alice@uni.test", "wrong password!!")
    assert user_row(app, "alice@uni.test")["locked_until"]
    c = app.test_client()
    request_reset(c, "alice@uni.test")
    token = latest_token(app)
    c.post(f"/reset-password/{token}", data={"new_password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    assert victim_session.get("/student/").status_code == 302    # old session ended
    assert user_row(app, "alice@uni.test")["locked_until"] is None


def test_reset_clears_forced_password_change(app, client):
    from tests.conftest import make_user
    uid = make_user(app, "staff", "forced@uni.test", "Forced Staff")
    with app.app_context():
        db = get_db("users")
        db.execute("UPDATE users SET must_change_password=1 WHERE id=?", (uid,))
        db.commit()
    request_reset(client, "forced@uni.test")
    token = latest_token(app)
    client.post(f"/reset-password/{token}", data={"new_password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    assert user_row(app, "forced@uni.test")["must_change_password"] == 0


def test_inactive_account_gets_no_email(app, client):
    from tests.conftest import make_user
    make_user(app, "student", "off@uni.test", "Off Student", "S3333333", active=0)
    request_reset(client, "off@uni.test")
    assert outbox(app) == []


def test_inactive_after_request_cannot_use_link(app, client, users):
    request_reset(client, "alice@uni.test")
    token = latest_token(app)
    with app.app_context():
        db = get_db("users")
        db.execute("UPDATE users SET is_active=0 WHERE email='alice@uni.test'")
        db.commit()
    assert client.get(f"/reset-password/{token}").status_code == 302


def test_per_account_request_limit(app, client, users):
    for _ in range(6):
        request_reset(client, "alice@uni.test")
    assert len(outbox(app)) == 3                       # limited to prevent inbox flooding


def test_request_endpoint_rate_limited(tmp_path):
    from cryptography.fernet import Fernet
    from app import create_app
    app = create_app({"TESTING": True, "INSTANCE_DIR": str(tmp_path), "SECRET_KEY": "k",
                      "FIELD_KEYS": Fernet.generate_key().decode(), "AUDIT_HMAC_KEY": "a",
                      "WTF_CSRF_ENABLED": False, "RATELIMIT_ENABLED": True,
                      "USE_MOCK_MONGO": True})
    c = app.test_client()
    codes = [c.post("/forgot-password", data={"email": "x@uni.test"}).status_code for _ in range(8)]
    assert 429 in codes


def test_reset_events_audited_without_secrets(app, client, users):
    request_reset(client, "alice@uni.test")
    token = latest_token(app)
    client.post(f"/reset-password/{token}", data={"new_password": NEW_PASSWORD, "confirm": NEW_PASSWORD})
    with app.app_context():
        rows = query_events(action_prefix="auth.reset", per_page=50)[0]
        actions = {r["action"] for r in rows}
        assert {"auth.reset_request", "auth.reset_complete"} <= actions
        for r in rows:
            assert token not in (r["details"] or "") and NEW_PASSWORD not in (r["details"] or "")


def test_reset_pages_not_cached(app, client, users):
    assert client.get("/forgot-password").headers["Cache-Control"] == "no-store"


def test_csrf_enforced_on_reset_forms(app, users):
    app.config["WTF_CSRF_ENABLED"] = True
    c = app.test_client()
    assert c.post("/forgot-password", data={"email": "alice@uni.test"}).status_code == 400
