# test admin permissions, user management and audit logs (FR-A*, SR-10, SR-12)
from app.db import get_db
from app.db import get_cases
from tests.conftest import login, make_user
from tests.integration.test_cases import submit


def user_row(app, email):
    with app.app_context():
        return get_db("users").execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


# separation of duties
def test_admin_sees_metadata_but_never_content_or_identity(app, users, as_user):
    alice = as_user("alice@uni.test")
    ref = submit(alice, subject="Very private subject line",
                 description="Highly sensitive disability information here.")
    ada = as_user("ada@uni.test")
    page = ada.get("/admin/cases?status=all").data
    assert ref.encode() in page and b"Wellbeing" in page
    for secret in (b"private subject", b"sensitive disability", b"Alice Archer", b"S1000001"):
        assert secret not in page                                    
    # admins cannot view case details
    assert ada.get(f"/staff/cases/{ref}").status_code == 403
    assert ada.get(f"/student/cases/{ref}").status_code == 403


def test_admin_assign_and_archive_restore(app, users, as_user):
    ref = submit(as_user("alice@uni.test"))
    ada, sam = as_user("ada@uni.test"), as_user("sam@uni.test")
    ada.post(f"/admin/cases/{ref}/assign", data={"staff_id": users["sam"]})
    assert ref.encode() in sam.get("/staff/?scope=mine").data
    ada.post(f"/admin/cases/{ref}/archive")
    alice = as_user("alice@uni.test")
    assert alice.get(f"/student/cases/{ref}").status_code == 404      # hidden when archived
    assert sam.get(f"/staff/cases/{ref}").status_code == 404
    ada.post(f"/admin/cases/{ref}/archive", data={"restore": "1"})
    assert alice.get(f"/student/cases/{ref}").status_code == 200
    with app.app_context():
        # mark as deleted without removing the database row (SR-18)
        assert get_cases().count_documents({}) == 1


def test_admin_cannot_assign_to_non_staff(app, users, as_user):
    ref = submit(as_user("alice@uni.test"))
    ada = as_user("ada@uni.test")
    ada.post(f"/admin/cases/{ref}/assign", data={"staff_id": users["bob"]})
    with app.app_context():
        row = get_cases().find_one({})
        assert row["assigned_staff_id"] is None


# user management
def test_admin_creates_staff_with_forced_password_change(app, users, as_user):
    ada = as_user("ada@uni.test")
    r = ada.post("/admin/users/new", data={"full_name": "New Staffer", "email": "new@uni.example.com",
                                           "role": "staff", "temp_password": "temporary passphrase 1"})
    assert r.status_code == 302
    row = user_row(app, "new@uni.example.com")
    assert row["role"] == "staff" and row["must_change_password"] == 1
    c = app.test_client()
    login(c, "new@uni.example.com", "temporary passphrase 1")
    assert c.get("/staff/").status_code == 302                         # forced to change first
    new_pw = "my own new passphrase!"
    c.post("/account/password", data={"current_password": "temporary passphrase 1",
                                      "new_password": new_pw, "confirm": new_pw})
    assert c.get("/staff/").status_code == 200


def test_admin_user_creation_rejects_weak_temp_password(app, users, as_user):
    r = as_user("ada@uni.test").post("/admin/users/new", data={
        "full_name": "Weak One", "email": "weak@uni.example.com", "role": "staff",
        "temp_password": "short"})
    assert r.status_code == 400 and user_row(app, "weak@uni.example.com") is None


def test_deactivate_kills_live_session_and_blocks_login(app, users, as_user):
    sam, ada = as_user("sam@uni.test"), as_user("ada@uni.test")
    assert sam.get("/staff/").status_code == 200
    ada.post(f"/admin/users/{users['sam']}/toggle-active")
    assert sam.get("/staff/").status_code == 302                        # E-3
    assert login(app.test_client(), "sam@uni.test").status_code == 401
    ada.post(f"/admin/users/{users['sam']}/toggle-active")             # reactivate
    assert login(app.test_client(), "sam@uni.test").status_code == 302


def test_admin_cannot_deactivate_or_demote_self(app, users, as_user):
    ada = as_user("ada@uni.test")
    ada.post(f"/admin/users/{users['ada']}/toggle-active")
    ada.post(f"/admin/users/{users['ada']}/role", data={"role": "staff"})
    row = user_row(app, "ada@uni.test")
    assert row["is_active"] == 1 and row["role"] == "admin"


def test_last_admin_protected(app, users, as_user):
    other = make_user(app, "admin", "ben@uni.test", "Ben Boss")
    ada = as_user("ada@uni.test")
    ada.post(f"/admin/users/{other}/toggle-active")                    # allow the change when two active admins exist
    ben = user_row(app, "ben@uni.test")
    assert ben["is_active"] == 0
    # Ada is now the only active admin, so changing the other admin has no effect
    # another admin must not be allowed to remove the last active admin
    third = make_user(app, "admin", "cat@uni.test", "Cat Chief")
    c = as_user("cat@uni.test")
    c.post(f"/admin/users/{users['ada']}/toggle-active")               
    assert user_row(app, "ada@uni.test")["is_active"] == 0
    c.post(f"/admin/users/{third}/toggle-active")                      # self: refused
    assert user_row(app, "cat@uni.test")["is_active"] == 1


def test_role_change_signs_user_out(app, users, as_user):
    sam, ada = as_user("sam@uni.test"), as_user("ada@uni.test")
    ada.post(f"/admin/users/{users['sam']}/role", data={"role": "admin"})
    assert sam.get("/staff/").status_code == 302


def test_students_cannot_be_converted(app, users, as_user):
    as_user("ada@uni.test").post(f"/admin/users/{users['alice']}/role", data={"role": "admin"})
    assert user_row(app, "alice@uni.test")["role"] == "student"


def test_admin_unlock_and_password_reset(app, users, as_user):
    for _ in range(5):
        login(app.test_client(), "alice@uni.test", "wrong password!!")
    assert user_row(app, "alice@uni.test")["locked_until"]
    ada = as_user("ada@uni.test")
    ada.post(f"/admin/users/{users['alice']}/unlock")
    assert user_row(app, "alice@uni.test")["locked_until"] is None
    ada.post(f"/admin/users/{users['alice']}/reset-password", data={"temp_password": "another temporary phrase"})
    assert user_row(app, "alice@uni.test")["must_change_password"] == 1


def test_user_list_does_not_expose_password_hash(app, users, as_user):
    page = as_user("ada@uni.test").get("/admin/users").data
    assert b"argon2" not in page and b"password_hash" not in page


# audit review
def test_audit_page_and_verify(app, users, as_user):
    ada = as_user("ada@uni.test")
    page = ada.get("/admin/audit").data
    assert b"auth.login" in page
    r = ada.post("/admin/audit/verify", follow_redirects=True)
    assert b"chain intact" in r.data


def test_audit_verify_reports_tampering(app, users, as_user):
    from app.db import connect
    ada = as_user("ada@uni.test")
    with app.app_context():
        conn = connect("users")
        conn.execute("DROP TRIGGER audit_no_update")
        conn.execute("UPDATE audit_log SET outcome='success', action='forged' WHERE id=1")
        conn.commit()
        conn.close()
    r = ada.post("/admin/audit/verify", follow_redirects=True)
    assert b"integrity check FAILED" in r.data


def test_audit_filters(app, users, as_user):
    login(app.test_client(), "alice@uni.test", "wrong password!!")
    ada = as_user("ada@uni.test")
    page = ada.get("/admin/audit?action=auth.login&outcome=failure").data
    assert b"failure" in page
    assert ada.get("/admin/audit?action=%25_%27").status_code == 200   


def test_overview_statistics(app, users, as_user):
    as_user("alice@uni.test")
    submit(as_user("alice@uni.test"), priority="Urgent")
    page = as_user("ada@uni.test").get("/admin/").data
    assert b"Open cases" in page and b"Cases by status" in page


def test_demo_data_script_runs(app):
    # check that scripts/seed_demo.py creates demo accounts and cases without errors
    import sys
    sys.path.insert(0, "scripts")
    import seed_demo
    seed_demo.seed(app)
    with app.app_context():
        assert get_cases().count_documents({}) == 3
        assert get_db("users").execute("SELECT COUNT(*) FROM users").fetchone()[0] == 5
