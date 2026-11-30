# test login, authentication and session security (FR-S1, FR-S2, SR-02..SR-05, SR-14)

from datetime import timedelta

from app.db import get_db
from app.security import iso, utcnow
from tests.conftest import PASSWORD, login, make_user, require_module

REGISTER = {
    "full_name": "Carol Carter", "student_id": "S2000001", "course": "BSc Computing",
    "email": "carol@leedstrinity.ac.uk", "password": PASSWORD, "confirm": PASSWORD,
}


def user_row(app, email):
    with app.app_context():
        return get_db("users").execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


# registration
def test_register_creates_student(app, client):
    r = client.post("/register", data=REGISTER)
    assert r.status_code == 302
    row = user_row(app, "carol@leedstrinity.ac.uk")
    assert row["role"] == "student" and row["student_id"] == "S2000001"
    assert row["password_hash"].startswith("$argon2id$")
    assert PASSWORD not in row["password_hash"]


def test_register_cannot_choose_role(app, client):
    """E-4 mass assignment: a posted 'role' field is ignored."""
    client.post("/register", data={**REGISTER, "role": "admin", "is_active": "1"})
    assert user_row(app, "carol@leedstrinity.ac.uk")["role"] == "student"


def test_register_weak_password_rejected(app, client):
    r = client.post("/register", data={**REGISTER, "password": "short", "confirm": "short"})
    assert r.status_code == 400
    assert user_row(app, "carol@leedstrinity.ac.uk") is None


def test_register_duplicate_gives_generic_message(app, client, users):
    make_user(app, "student", "dup@leedstrinity.ac.uk", "Dup Student", "S7777777")
    by_email = client.post("/register", data={**REGISTER, "email": "dup@leedstrinity.ac.uk"})
    by_id = client.post("/register", data={**REGISTER, "student_id": "S7777777"})
    for r in (by_email, by_id):
        assert r.status_code == 400
        assert b"could not create an account" in r.data
        assert b"already exists" not in r.data  # no enumeration (S-3)


def test_register_domain_allow_list(app, client):
    app.config["STUDENT_EMAIL_DOMAINS"] = ["other-university.ac.uk"]
    r = client.post("/register", data=REGISTER)
    assert r.status_code == 400 and user_row(app, "carol@leedstrinity.ac.uk") is None


def test_register_invalid_student_id(app, client):
    r = client.post("/register", data={**REGISTER, "student_id": "bad id!"})
    assert r.status_code == 400


# login
def test_login_success_and_redirect(app, client, users):
    require_module("student")
    r = login(client, "alice@uni.test")
    assert r.status_code == 302 and "/student/" in r.headers["Location"]
    assert client.get("/student/").status_code == 200


def test_login_is_case_insensitive_on_email(client, users):
    assert login(client, "ALICE@UNI.TEST").status_code == 302


def test_wrong_password_and_unknown_user_same_message(client, users):
    r1 = login(client, "alice@uni.test", "wrong password!!")
    r2 = login(client, "nobody@uni.test", "wrong password!!")
    assert r1.status_code == r2.status_code == 401
    assert b"Incorrect email or password" in r1.data and b"Incorrect email or password" in r2.data


def test_lockout_after_five_failures(app, client, users):
    for _ in range(5):
        login(client, "alice@uni.test", "wrong password!!")
    row = user_row(app, "alice@uni.test")
    assert row["locked_until"] is not None
    # reject even the correct password when the account is locked (S-2)
    assert login(client, "alice@uni.test", PASSWORD).status_code == 401


def test_lockout_expires(app, client, users):
    for _ in range(5):
        login(client, "alice@uni.test", "wrong password!!")
    with app.app_context():
        db = get_db("users")
        db.execute("UPDATE users SET locked_until=? WHERE email='alice@uni.test'",
                   (iso(utcnow() - timedelta(minutes=1)),))
        db.commit()
    assert login(client, "alice@uni.test", PASSWORD).status_code == 302  # D-3


def test_inactive_account_cannot_login(app, client):
    make_user(app, "student", "gone@uni.test", "Gone Student", "S9999999", active=0)
    assert login(client, "gone@uni.test").status_code == 401


def test_open_redirect_blocked(client, users):
    r = client.post("/login?next=https://evil.example", data={
        "email": "alice@uni.test", "password": PASSWORD})
    assert "evil.example" not in r.headers["Location"]
    r2 = client.post("/login?next=//evil.example", data={
        "email": "alice@uni.test", "password": PASSWORD})
    assert "evil.example" not in r2.headers["Location"]


def test_protected_page_redirects_to_login(client):
    require_module("student")
    r = client.get("/student/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


# logout
def test_logout_requires_post(client, users):
    require_module("student")
    login(client, "alice@uni.test")
    assert client.get("/logout").status_code == 405
    assert client.post("/logout").status_code == 302
    assert client.get("/student/").status_code == 302  # session gone


# sessions
def test_deactivation_ends_active_session(app, client, users):
    """E-3: an already signed-in user is cut off immediately."""
    require_module("student")
    login(client, "alice@uni.test")
    assert client.get("/student/").status_code == 200
    with app.app_context():
        db = get_db("users")
        db.execute("UPDATE users SET is_active=0 WHERE email='alice@uni.test'")
        db.commit()
    assert client.get("/student/").status_code == 302


def test_password_change_signs_out_other_sessions(app, users):
    require_module("student")
    c1, c2 = app.test_client(), app.test_client()
    login(c1, "alice@uni.test")
    login(c2, "alice@uni.test")
    new_pw = "a brand new passphrase!"
    r = c1.post("/account/password", data={"current_password": PASSWORD,
                                           "new_password": new_pw, "confirm": new_pw})
    assert r.status_code == 302
    assert c1.get("/student/").status_code == 200   # current device stays signed in
    assert c2.get("/student/").status_code == 302   # other device signed out


def test_password_change_wrong_current(client, users):
    login(client, "alice@uni.test")
    r = client.post("/account/password", data={"current_password": "nope nope nope!",
                    "new_password": "a brand new passphrase!", "confirm": "a brand new passphrase!"})
    assert r.status_code == 400


def test_idle_timeout(app, client, users):
    require_module("student")
    login(client, "alice@uni.test")
    with client.session_transaction() as s:
        s["last_seen"] = iso(utcnow() - timedelta(minutes=31))
    assert client.get("/student/").status_code == 302


def test_must_change_password_forced(app, client):
    require_module("staff")
    uid = make_user(app, "staff", "reset@uni.test", "Reset Staff")
    with app.app_context():
        db = get_db("users")
        db.execute("UPDATE users SET must_change_password=1 WHERE id=?", (uid,))
        db.commit()
    login(client, "reset@uni.test")
    r = client.get("/staff/")
    assert r.status_code == 302 and "/account/password" in r.headers["Location"]


# headers, CSRF, rate limit
def test_security_headers_present(client):
    r = client.get("/")
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["Referrer-Policy"] == "same-origin"


def test_authenticated_pages_not_cached(client, users):
    require_module("student")
    login(client, "alice@uni.test")
    assert client.get("/student/").headers["Cache-Control"] == "no-store"


def test_session_cookie_flags(client, users):
    r = login(client, "alice@uni.test")
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_csrf_enforced_on_login_when_enabled(app, users):
    app.config["WTF_CSRF_ENABLED"] = True
    c = app.test_client()
    r = c.post("/login", data={"email": "alice@uni.test", "password": PASSWORD})
    assert r.status_code == 400  # token missing


def test_login_rate_limited(tmp_path):
    from cryptography.fernet import Fernet
    from app import create_app
    app = create_app({"TESTING": True, "INSTANCE_DIR": str(tmp_path), "SECRET_KEY": "k",
                      "FIELD_KEYS": Fernet.generate_key().decode(), "AUDIT_HMAC_KEY": "a",
                      "WTF_CSRF_ENABLED": False, "RATELIMIT_ENABLED": True,
                      "USE_MOCK_MONGO": True})
    c = app.test_client()
    codes = [c.post("/login", data={"email": "x@uni.test", "password": "wrong wrong wrong"}).status_code
             for _ in range(12)]
    assert 429 in codes  # D-1 / S-2


def test_error_pages_do_not_leak(client):
    r = client.get("/definitely-not-a-page")
    assert r.status_code == 404 and b"Traceback" not in r.data


def test_audit_records_login_events(app, client, users):
    from app.audit import query_events
    login(client, "alice@uni.test", "wrong password!!")
    login(client, "alice@uni.test")
    with app.app_context():
        rows, total = query_events("auth.login")
        outcomes = [r["outcome"] for r in rows]
        assert "failure" in outcomes and "success" in outcomes
        assert all("password" not in (r["details"] or "").lower() for r in rows)
