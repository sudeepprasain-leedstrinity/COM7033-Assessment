# test that every page renders for each user role and follows the strict CSP
# catch template errors that API tests may miss and make sure the interface follows security rules
# prevent inline styles and scripts that the Content-Security-Policy would block
# check that pop-ups appear on pages where they are expected
# make sure students cannot see internal notes


import re

import pytest

from tests.integration.test_cases import submit


@pytest.fixture
def seeded(app, users, as_user):
    """One case, claimed by Sam, with a public reply and an internal note."""
    alice, sam = as_user("alice@uni.test"), as_user("sam@uni.test")
    ref = submit(alice, priority="Urgent")
    sam.post(f"/staff/cases/{ref}/claim")
    sam.post(f"/staff/cases/{ref}/message", data={"body": "Hello Alice, how can I help?", "visibility": "student"})
    sam.post(f"/staff/cases/{ref}/message", data={"body": "SECRET-INTERNAL-NOTE", "visibility": "internal"})
    return ref


PUBLIC = ["/", "/login", "/register", "/forgot-password", "/privacy"]


@pytest.mark.parametrize("path", PUBLIC)
def test_public_pages_render(client, path):
    r = client.get(path)
    assert r.status_code == 200
    assert b"Student Support" in r.data


def test_all_role_pages_render(app, users, as_user, seeded):
    ref = seeded
    pages = {
        "alice@uni.test": ["/student/", f"/student/cases/{ref}", "/student/cases/new", "/account/password"],
        "sam@uni.test": ["/staff/", "/staff/?scope=mine", f"/staff/cases/{ref}"],
        "ada@uni.test": ["/admin/", "/admin/cases", "/admin/users", "/admin/users/new", "/admin/audit"],
    }
    for email, paths in pages.items():
        c = as_user(email)
        for path in paths:
            r = c.get(path)
            assert r.status_code == 200, f"{email} {path}"
            html = r.data.decode()
            assert not re.search(r'\sstyle="', html), f"inline style on {path} would be blocked by CSP"
            assert "<script>" not in html and "onclick=" not in html


def test_admin_forms_are_on_the_page(as_user, seeded):
    """Assign / reset-password forms are plain forms inside the table rows (no pop-ups)."""
    admin = as_user("ada@uni.test")
    assert b"Reassign" in admin.get("/admin/cases").data
    assert b"Reset password" in admin.get("/admin/users").data


def test_internal_note_only_visible_to_staff(as_user, seeded):
    assert b"SECRET-INTERNAL-NOTE" in as_user("sam@uni.test").get(f"/staff/cases/{seeded}").data
    assert b"SECRET-INTERNAL-NOTE" not in as_user("alice@uni.test").get(f"/student/cases/{seeded}").data


def test_admin_pages_never_contain_case_text(as_user, seeded):
    admin = as_user("ada@uni.test")
    for path in ("/admin/", "/admin/cases"):
        body = admin.get(path).data
        assert b"Feeling overwhelmed" not in body and b"struggling" not in body
        assert b"Alice Archer" not in body


def test_error_page_uses_layout(client):
    r = client.get("/definitely-not-a-page")
    assert r.status_code == 404 and b"Page not found" in r.data


def test_static_assets_served(client):
    for path in ("/static/css/app.css", "/static/js/app.js", "/static/img/favicon.svg"):
        assert client.get(path).status_code == 200, path


def test_csp_header_blocks_inline_content(client):
    csp = client.get("/login").headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "style-src 'self'" in csp and "'unsafe-inline'" not in csp


def test_archived_case_rules(app, users, as_user, seeded):
    """Archived cases vanish for students and staff, cannot be assigned, and can be restored."""
    ref = seeded
    admin, alice, sam = as_user("ada@uni.test"), as_user("alice@uni.test"), as_user("sam@uni.test")
    admin.post(f"/admin/cases/{ref}/archive")
    assert alice.get(f"/student/cases/{ref}").status_code == 404
    assert sam.get(f"/staff/cases/{ref}").status_code == 404
    admin.post(f"/admin/cases/{ref}/assign", data={"staff_id": users["tina"]})  # refused: archived
    page = admin.get("/admin/cases?archived=1").data
    assert ref.encode() in page and b"Restore" in page
    admin.post(f"/admin/cases/{ref}/archive", data={"restore": "1"})
    assert alice.get(f"/student/cases/{ref}").status_code == 200


def test_case_owned_by_colleague_is_closed_to_other_staff(app, users, as_user, seeded):
    """Sam already owns the case: Tina cannot open it or claim it."""
    tina = as_user("tina@uni.test")
    assert tina.get(f"/staff/cases/{seeded}").status_code == 404
    assert tina.post(f"/staff/cases/{seeded}/claim").status_code == 404


def test_admin_can_reassign_owned_case(app, users, as_user, seeded):
    admin = as_user("ada@uni.test")
    admin.post(f"/admin/cases/{seeded}/assign", data={"staff_id": users["tina"]})
    assert as_user("tina@uni.test").get(f"/staff/cases/{seeded}").status_code == 200
    assert as_user("sam@uni.test").get(f"/staff/cases/{seeded}").status_code == 404


def test_account_menu_has_password_and_sign_out(users, as_user):
    page = as_user("alice@uni.test").get("/student/").data
    assert b"Change password" in page and b"Sign out" in page and b'class="menu"' in page


def test_admin_popups_exist(as_user, seeded):
    admin = as_user("ada@uni.test")
    assert b'id="assign-dialog"' in admin.get("/admin/cases").data
    users = admin.get("/admin/users").data
    assert b'id="reset-dialog"' in users and b'id="role-dialog"' in users


def test_student_filters_and_clickable_rows(as_user, seeded):
    alice = as_user("alice@uni.test")
    page = alice.get("/student/").data
    assert b'data-href="/student/cases/' in page          # the whole row opens the case
    # a search that matches nothing keeps the page working and says so
    assert b"No requests match" in alice.get("/student/?q=zzzzzz").data
    # the reference is searchable, and so is a category filter
    assert seeded.encode() in alice.get(f"/student/?q={seeded[:8].lower()}").data
    assert b"No requests match" in alice.get("/student/?category=Financial").data
    # junk filter values are ignored, not trusted
    assert alice.get("/student/?view=<script>&category=%27").status_code == 200


def test_back_is_a_plain_link_with_an_arrow(as_user, seeded):
    page = as_user("alice@uni.test").get(f"/student/cases/{seeded}").data
    assert b'class="back-link"' in page and b'aria-label="Back to my requests"' in page
    assert b"Back to my requests</a>" not in page          # the visible text is just "Back"


def test_home_and_privacy_pages(client):
    home = client.get("/").data
    assert b"Who can see what" not in home and b"Get the support you need" in home
    privacy = client.get("/privacy").data
    assert b'class="center"' not in privacy and b"in plain English" not in privacy
    assert b"card-accent" not in privacy


def test_sign_in_pages_have_no_filler_sentences(client):
    assert b"Staff and administrator accounts are made by the service" not in client.get("/register").data
    for path in ("/login", "/register", "/forgot-password"):
        page = client.get(path).data
        assert b"auth-card" in page and b"auth-logo" not in page


def test_student_category_chips(users, as_user, seeded):
    page = as_user("alice@uni.test").get("/student/?category=Wellbeing").data
    assert b'class="chip"' in page and b"<option" not in page.split(b'class="chips"')[1].split(b"</div>")[0]


def test_staff_queue_has_no_open_button_but_rows_click(users, as_user, seeded):
    page = as_user("sam@uni.test").get("/staff/").data
    assert b'data-href="/staff/cases/' in page and b">Open</a>" not in page


def test_staff_case_actions_panel(users, as_user, seeded):
    page = as_user("sam@uni.test").get(f"/staff/cases/{seeded}").data
    assert b"Change status" in page and b"Hand back to queue" in page and b"btn-danger-outline" in page


def test_admin_overview_has_quick_actions_and_no_filler(users, as_user, seeded):
    page = as_user("ada@uni.test").get("/admin/").data
    assert b"Quick actions" in page and b"What to look at next" not in page
    assert b"never what a student wrote" not in page and b"card-accent" not in page


def test_users_table_hides_student_ids_and_marks_deactivate_red(users, as_user):
    page = as_user("ada@uni.test").get("/admin/users").data
    assert b"S1000001" not in page and b"S100" not in page
    assert b"btn-danger-outline" in page and b"badge-role-student" in page


def test_new_request_category_tiles_and_priority_dropdown(users, as_user):
    page = as_user("alice@uni.test").get("/student/cases/new").data
    assert b'class="cat-choices"' in page and b'type="radio" name="category"' in page
    for name in (b"cat-academic", b"cat-financial", b"cat-wellbeing", b"cat-disability", b"cat-accommodation", b"cat-other"):
        assert name in page                                   # each category has its own colour class
    assert b'<select id="priority"' in page                   # priority is an ordinary dropdown


def test_student_table_has_no_open_button(users, as_user, seeded):
    page = as_user("alice@uni.test").get("/student/").data
    assert b'data-href="/student/cases/' in page and b">Open</a>" not in page


def test_staff_case_page_is_two_columns(users, as_user, seeded):
    page = as_user("sam@uni.test").get(f"/staff/cases/{seeded}").data
    assert b'class="split"' in page and b"<aside>" in page and b"Conversation" in page
    assert page.index(b"<aside>") < page.index(b"Conversation")      # info and actions first, then messages


def test_account_menu_has_no_account_wording(users, as_user):
    page = as_user("sam@uni.test").get("/staff/").data
    assert b"Staff account" not in page and b"Student account" not in page and b"alice" not in page
    assert b"sam@uni.test" in page


def test_home_hero_card_has_progress_steps(client):
    page = client.get("/").data
    assert b'class="hero-card"' in page and b'class="stepper"' in page and b"My requests" in page


def test_page_titles_are_plain_text(users, as_user, seeded):
    # regression: check that pop-ups do not appear inside the page title on admin pages
    import re
    for email, path in (("ada@uni.test", "/admin/cases"), ("ada@uni.test", "/admin/users"),
                        ("sam@uni.test", "/staff/"), ("alice@uni.test", "/student/")):
        page = as_user(email).get(path).data.decode()
        title = re.search(r"<title>(.*?)</title>", page, re.S).group(1)
        assert "<" not in title, path
        assert page.count('id="assign-dialog"') <= 1 and page.count('id="reset-dialog"') <= 1


def test_staff_can_take_and_hand_back_from_the_queue(users, as_user, seeded):
    sam = as_user("sam@uni.test")
    page = sam.get("/staff/").data
    assert b'id="take-dialog"' in page and b'id="release-dialog"' in page
    assert b"Hand back</button>" in page                      # Sam owns the seeded case
    case = sam.get(f"/staff/cases/{seeded}").data
    assert b"Hand back to queue" in case and b'id="release-dialog"' in case


def test_student_can_withdraw_from_the_table_and_the_case_page(users, as_user, seeded):
    alice = as_user("alice@uni.test")
    assert b'data-dialog="withdraw-dialog"' in alice.get("/student/").data
    page = alice.get(f"/student/cases/{seeded}").data
    assert b'class="split"' in page and b'id="withdraw-dialog"' in page and b'class="stepper"' in page
