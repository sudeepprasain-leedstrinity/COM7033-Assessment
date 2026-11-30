# test case management, workflows, user permissions, access control and encryption (FR-S*, FR-T*, SR-06..SR-10, SR-16)

import re

import pytest

from app.db import get_cases
from tests.conftest import PASSWORD, require_module

CASE = {"category": "Wellbeing", "priority": "Normal", "subject": "Feeling overwhelmed",
        "description": "I have been struggling to cope with my workload this term.",
        "consent": "y"}


def submit(client, **over):
    r = client.post("/student/cases/new", data={**CASE, **over})
    assert r.status_code == 302, r.data[:300]
    return re.search(r"SSR-[0-9A-F]{8}", r.headers["Location"]).group(0)


def case_row(app, ref):
    with app.app_context():
        return get_cases().find_one({"reference": ref})  # raw MongoDB document


# student: create/read
def test_student_creates_case_and_sees_it(app, users, as_user):
    alice = as_user("alice@uni.test")
    ref = submit(alice)
    page = alice.get("/student/").data
    assert ref.encode() in page and b"Feeling overwhelmed" in page
    detail = alice.get(f"/student/cases/{ref}")
    assert detail.status_code == 200 and b"struggling to cope" in detail.data


def test_case_content_encrypted_at_rest(app, users, as_user):
    ref = submit(as_user("alice@uni.test"))
    row = case_row(app, ref)
    raw = bytes(row["subject_enc"]) + bytes(row["description_enc"])
    assert b"overwhelmed" not in raw and b"struggling" not in raw  # SR-08
    # and not anywhere else in the stored MongoDB document either (conversation included)
    assert "struggling to cope" not in repr(row)


def test_case_validation(app, users, as_user):
    alice = as_user("alice@uni.test")
    for bad in ({"subject": "hi"}, {"description": "too short"}, {"category": "Hacking"},
                {"priority": "Critical!!"}):
        assert alice.post("/student/cases/new", data={**CASE, **bad}).status_code == 400
    # consent is mandatory (ETH-1)
    data = {k: v for k, v in CASE.items() if k != "consent"}
    assert alice.post("/student/cases/new", data=data).status_code == 400


def test_xss_payload_is_escaped(app, users, as_user):
    alice = as_user("alice@uni.test")
    ref = submit(alice, subject="<script>alert(1)</script> hello",
                 description="<img src=x onerror=alert(1)> plus more text here")
    page = alice.get(f"/student/cases/{ref}").data
    assert b"<script>alert(1)</script>" not in page and b"<img src=x" not in page
    assert b"&lt;script&gt;" in page


def test_sql_injection_string_stored_literally(app, users, as_user):
    alice = as_user("alice@uni.test")
    ref = submit(alice, subject="x'); DROP TABLE cases;-- ok")
    assert alice.get(f"/student/cases/{ref}").status_code == 200
    assert case_row(app, ref) is not None


def test_sql_injection_in_search_param(app, users, as_user):
    sam = as_user("sam@uni.test")
    r = sam.get("/staff/?q=' OR 1=1 --&status=all")
    assert r.status_code == 200


# IDOR / RBAC
def test_student_cannot_see_other_students_case(app, users, as_user):
    ref = submit(as_user("alice@uni.test"))
    bob = as_user("bob@uni.test")
    for path in (f"/student/cases/{ref}", f"/student/cases/{ref}/edit"):
        assert bob.get(path).status_code == 404  # 404, not 403 (I-1)
    assert bob.post(f"/student/cases/{ref}/reply", data={"body": "hello there"}).status_code == 404
    assert bob.post(f"/student/cases/{ref}/withdraw").status_code == 404
    assert ref.encode() not in bob.get("/student/").data


def test_unknown_or_malformed_reference_is_404(app, users, as_user):
    alice = as_user("alice@uni.test")
    assert alice.get("/student/cases/SSR-00000000").status_code == 404
    assert alice.get("/student/cases/1%20OR%201=1").status_code == 404


@pytest.mark.parametrize("path", ["/staff/", "/admin/", "/admin/users", "/admin/audit", "/admin/cases"])
def test_student_blocked_from_staff_and_admin(app, users, as_user, path):
    require_module(path.split("/")[1])
    assert as_user("alice@uni.test").get(path).status_code == 403  # E-1


@pytest.mark.parametrize("path", ["/student/", "/student/cases/new", "/admin/", "/admin/audit"])
def test_staff_blocked_from_student_and_admin(app, users, as_user, path):
    require_module(path.split("/")[1])
    assert as_user("sam@uni.test").get(path).status_code == 403


@pytest.mark.parametrize("path", ["/student/", "/staff/"])
def test_admin_blocked_from_student_and_staff_areas(app, users, as_user, path):
    assert as_user("ada@uni.test").get(path).status_code == 403


@pytest.mark.parametrize("path", ["/student/", "/staff/", "/admin/", "/admin/users"])
def test_anonymous_redirected_to_login(client, path):
    require_module(path.split("/")[1])
    r = client.get(path)
    assert r.status_code == 302 and "/login" in r.headers["Location"]


# student: update/withdraw
def test_student_can_edit_while_new_only(app, users, as_user):
    alice, sam = as_user("alice@uni.test"), as_user("sam@uni.test")
    ref = submit(alice)
    r = alice.post(f"/student/cases/{ref}/edit", data={**CASE, "subject": "Updated subject here"})
    assert r.status_code == 302
    assert b"Updated subject here" in alice.get(f"/student/cases/{ref}").data
    sam.post(f"/staff/cases/{ref}/claim")
    r = alice.post(f"/student/cases/{ref}/edit", data={**CASE, "subject": "Sneaky change now"})
    assert r.status_code == 302  # redirected away with a warning (SR-16 / integrity)
    assert b"Sneaky" not in alice.get(f"/student/cases/{ref}").data


def test_student_withdraw_closes_case(app, users, as_user):
    alice = as_user("alice@uni.test")
    ref = submit(alice)
    alice.post(f"/student/cases/{ref}/withdraw")
    assert case_row(app, ref)["status"] == "Closed"
    # no replies after closing
    assert alice.post(f"/student/cases/{ref}/reply", data={"body": "still there?"}).status_code == 403


# staff workflow
def test_staff_queue_shows_unassigned_and_hides_other_staff_cases(app, users, as_user):
    ref = submit(as_user("alice@uni.test"))
    sam, tina = as_user("sam@uni.test"), as_user("tina@uni.test")
    assert ref.encode() in sam.get("/staff/").data and ref.encode() in tina.get("/staff/").data
    sam.post(f"/staff/cases/{ref}/claim")
    assert ref.encode() in sam.get("/staff/").data
    assert ref.encode() not in tina.get("/staff/").data           # E-2
    assert tina.get(f"/staff/cases/{ref}").status_code == 404
    assert tina.post(f"/staff/cases/{ref}/status", data={"status": "Closed"}).status_code == 404


def test_claim_moves_to_in_progress_and_is_exclusive(app, users, as_user):
    ref = submit(as_user("alice@uni.test"))
    sam, tina = as_user("sam@uni.test"), as_user("tina@uni.test")
    sam.post(f"/staff/cases/{ref}/claim")
    row = case_row(app, ref)
    assert row["status"] == "In Progress" and row["assigned_staff_name"] == "Sam Support"
    tina.post(f"/staff/cases/{ref}/claim")
    assert case_row(app, ref)["assigned_staff_name"] == "Sam Support"  # still Sam


def test_staff_must_own_case_to_change_it(app, users, as_user):
    ref = submit(as_user("alice@uni.test"))
    sam = as_user("sam@uni.test")
    assert sam.post(f"/staff/cases/{ref}/status", data={"status": "In Progress"}).status_code == 403
    assert sam.post(f"/staff/cases/{ref}/message",
                    data={"body": "hello", "visibility": "student"}).status_code == 403


def test_status_transition_rules(app, users, as_user):
    ref = submit(as_user("alice@uni.test"))
    sam = as_user("sam@uni.test")
    sam.post(f"/staff/cases/{ref}/claim")                                    # -> In Progress
    sam.post(f"/staff/cases/{ref}/status", data={"status": "New"})           # illegal
    assert case_row(app, ref)["status"] == "In Progress"
    sam.post(f"/staff/cases/{ref}/status", data={"status": "Awaiting Student"})
    assert case_row(app, ref)["status"] == "Awaiting Student"
    sam.post(f"/staff/cases/{ref}/status", data={"status": "Closed"})
    row = case_row(app, ref)
    assert row["status"] == "Closed" and row["closed_at"]
    sam.post(f"/staff/cases/{ref}/status", data={"status": "In Progress"})   # reopen
    assert case_row(app, ref)["status"] == "In Progress"


def test_internal_notes_never_reach_student(app, users, as_user):
    """I-9: the single most important confidentiality rule for staff notes."""
    alice, sam = as_user("alice@uni.test"), as_user("sam@uni.test")
    ref = submit(alice)
    sam.post(f"/staff/cases/{ref}/claim")
    sam.post(f"/staff/cases/{ref}/message",
             data={"body": "INTERNAL: possible safeguarding concern", "visibility": "internal"})
    sam.post(f"/staff/cases/{ref}/message",
             data={"body": "Hi Alice, can you tell me more?", "visibility": "student"})
    student_view = alice.get(f"/student/cases/{ref}").data
    assert b"safeguarding" not in student_view
    assert b"can you tell me more" in student_view
    staff_view = sam.get(f"/staff/cases/{ref}").data
    assert b"safeguarding" in staff_view and b"Internal note" in staff_view


def test_student_reply_returns_case_to_in_progress(app, users, as_user):
    alice, sam = as_user("alice@uni.test"), as_user("sam@uni.test")
    ref = submit(alice)
    sam.post(f"/staff/cases/{ref}/claim")
    sam.post(f"/staff/cases/{ref}/status", data={"status": "Awaiting Student"})
    alice.post(f"/student/cases/{ref}/reply", data={"body": "Here is more information."})
    assert case_row(app, ref)["status"] == "In Progress"  # FR-S7


def test_release_returns_case_to_queue(app, users, as_user):
    ref = submit(as_user("alice@uni.test"))
    sam, tina = as_user("sam@uni.test"), as_user("tina@uni.test")
    sam.post(f"/staff/cases/{ref}/claim")
    sam.post(f"/staff/cases/{ref}/release")
    assert case_row(app, ref)["assigned_staff_id"] is None
    assert ref.encode() in tina.get("/staff/").data


def test_staff_filters_and_urgent_first(app, users, as_user):
    alice, sam = as_user("alice@uni.test"), as_user("sam@uni.test")
    normal = submit(alice, subject="Normal request here")
    urgent = submit(alice, subject="Urgent request here", priority="Urgent", category="Financial")
    page = sam.get("/staff/").data.decode()
    assert page.index(urgent) < page.index(normal)
    only_fin = sam.get("/staff/?category=Financial").data.decode()
    assert urgent in only_fin and normal not in only_fin
    by_id = sam.get("/staff/?q=S1000001").data.decode()
    assert urgent in by_id


def test_views_and_changes_are_audited(app, users, as_user):
    from app.audit import query_events
    ref = submit(as_user("alice@uni.test"))
    sam = as_user("sam@uni.test")
    sam.post(f"/staff/cases/{ref}/claim")
    sam.get(f"/staff/cases/{ref}")
    with app.app_context():
        actions = [r["action"] for r in query_events(page=1, per_page=100)[0]]
    for expected in ("case.create", "case.claim", "case.view", "case.status"):
        assert expected in actions
    # R-1: keep case content out of audit logs
    with app.app_context():
        for r in query_events(per_page=100)[0]:
            assert "overwhelmed" not in (r["details"] or "")


def test_idor_denials_are_logged(app, users, as_user):
    from app.audit import query_events
    ref = submit(as_user("alice@uni.test"))
    as_user("bob@uni.test").get(f"/student/cases/{ref}")
    with app.app_context():
        denied = query_events(outcome="denied")[0]
        assert any(r["action"] == "access.denied" for r in denied)


def test_csrf_protects_state_changes(app, users):
    app.config["WTF_CSRF_ENABLED"] = True
    c = app.test_client()
    # log in with a real token
    page = c.get("/login").data.decode()
    token = re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)
    r = c.post("/login", data={"email": "sam@uni.test", "password": PASSWORD, "csrf_token": token})
    assert r.status_code == 302
    r = c.post("/staff/cases/SSR-AAAAAAAA/claim")          # no token
    assert r.status_code == 400
