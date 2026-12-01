# test complete user journeys through real HTTP requests with CSRF protection enabled
# send requests the same way a browser would
import re

from app.audit import verify_chain
from app.db import get_db
from app.security import hash_password, now_iso

PW = "an end to end passphrase"


class Browser:
    # small browser helper that gets and submits real CSRF tokens
    def __init__(self, app):
        self.c = app.test_client()

    def token(self, path):
        html = self.c.get(path, follow_redirects=True).data.decode()
        m = re.search(r'name="csrf_token" value="([^"]+)"', html)
        assert m, f"no CSRF token on {path}"
        return m.group(1)

    def post(self, path, data=None, form_page=None, **kw):
        data = dict(data or {})
        data["csrf_token"] = self.token(form_page or path)
        return self.c.post(path, data=data, **kw)

    def login(self, email, password):
        return self.post("/login", {"email": email, "password": password})


def test_full_support_journey(app):
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        db = get_db("users")
        for email, name, role in (("staff@e2e.example.com", "Sue Staff", "staff"),
                                  ("admin@e2e.example.com", "Al Admin", "admin")):
            db.execute("INSERT INTO users (full_name,email,role,password_hash,created_at) "
                       "VALUES (?,?,?,?,?)", (name, email, role, hash_password(PW), now_iso()))
        db.commit()

    # Student registers, signs in and submits a request
    student = Browser(app)
    r = student.post("/register", {
        "full_name": "Eve Example", "student_id": "S5550001", "course": "BSc Law",
        "email": "eve@e2e.example.com", "password": PW, "confirm": PW})
    assert r.status_code == 302
    assert student.login("eve@e2e.example.com", PW).status_code == 302
    r = student.post("/student/cases/new", {
        "category": "Academic", "priority": "Normal", "subject": "Extension on coursework",
        "description": "I was ill for a week and need an extension for my coursework.",
        "consent": "y"}, form_page="/student/cases/new")
    ref = re.search(r"SSR-[0-9A-F]{8}", r.headers["Location"]).group(0)

    # Staff claims, asks a question and leaves a private note
    staff = Browser(app)
    staff.login("staff@e2e.example.com", PW)
    assert ref.encode() in staff.c.get("/staff/").data
    staff.post(f"/staff/cases/{ref}/claim", form_page=f"/staff/cases/{ref}")
    staff.post(f"/staff/cases/{ref}/message", {
        "body": "Could you share the date you became ill?", "visibility": "student"},
        form_page=f"/staff/cases/{ref}")
    staff.post(f"/staff/cases/{ref}/message", {
        "body": "Check medical evidence policy before approving", "visibility": "internal"},
        form_page=f"/staff/cases/{ref}")
    staff.post(f"/staff/cases/{ref}/status", {"status": "Awaiting Student"},
               form_page=f"/staff/cases/{ref}")

    # Student sees the question (but not the note) and replies
    page = student.c.get(f"/student/cases/{ref}").data
    assert b"share the date" in page and b"medical evidence policy" not in page
    assert b"waiting for your reply" in page
    student.post(f"/student/cases/{ref}/reply", {"body": "It was the 3rd of November."},
                 form_page=f"/student/cases/{ref}")

    # Staff resolves the case
    staff.post(f"/staff/cases/{ref}/status", {"status": "Closed"}, form_page=f"/staff/cases/{ref}")
    assert b"Closed" in student.c.get("/student/").data

    # Admin reviews statistics and the audit log, without reading content
    admin = Browser(app)
    admin.login("admin@e2e.example.com", PW)
    cases_page = admin.c.get("/admin/cases?status=all").data
    assert ref.encode() in cases_page and b"extension" not in cases_page.lower()
    audit_page = admin.c.get("/admin/audit").data
    for action in (b"case.create", b"case.claim", b"case.note", b"case.status"):
        assert action in audit_page
    r = admin.post("/admin/audit/verify", form_page="/admin/audit", follow_redirects=True)
    assert b"chain intact" in r.data

    # The audit chain is intact end to end
    with app.app_context():
        ok, count, _ = verify_chain()
        assert ok and count > 10

    # Sign-out ends the session
    student.post("/logout", form_page="/student/")
    assert student.c.get("/student/").status_code == 302


def test_forgot_password_journey(app):
    """A locked-out student recovers their account through the emailed link."""
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        db = get_db("users")
        db.execute("INSERT INTO users (student_id, full_name, email, course, role, password_hash, "
                   "created_at) VALUES ('S7000001','Una Forgetful','una@e2e.example.com','BSc Art',"
                   "'student',?,?)", (hash_password(PW), now_iso()))
        db.commit()

    browser = Browser(app)
    # request a password reset link because they cannot remember their password
    assert b"Forgot your password?" in browser.c.get("/login").data
    r = browser.post("/forgot-password", {"email": "una@e2e.example.com"})
    assert r.status_code == 302
    mail = app.extensions["dev_outbox"][-1]
    token = re.search(r"/reset-password/([\w-]+)", mail["body"]).group(1)

    # open the reset link and choose a new password
    new_pw = "my brand new passphrase"
    r = browser.post(f"/reset-password/{token}",
                     {"new_password": new_pw, "confirm": new_pw},
                     form_page=f"/reset-password/{token}")
    assert r.status_code == 302

    # check that the old password fails, the new password works and the reset link cannot be reused
    assert Browser(app).login("una@e2e.example.com", PW).status_code == 401
    assert Browser(app).login("una@e2e.example.com", new_pw).status_code == 302
    assert browser.c.get(f"/reset-password/{token}").status_code == 302
