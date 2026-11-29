# test the MongoDB functions and case service rules
# each test links to the security threat 

import pytest
from pymongo.errors import DuplicateKeyError

from app.db import INDEXES, MongoUnavailable, get_cases, init_mongo
from app import cases

USER = {"id": 7, "student_id": "S1000007", "full_name": "Zed Student", "course": "BSc", "role": "student"}
STAFF = {"id": 3, "full_name": "Sam Staff", "role": "staff"}


def make_case(app, **over):
    with app.app_context():
        ref = cases.create_case(USER, "Wellbeing", "Normal", "A subject here", "A long enough description of the problem.")
        if over:
            get_cases().update_one({"reference": ref}, {"$set": over})
        return ref


# mongo layer
def test_indexes_created(app):
    with app.app_context():
        names = set(get_cases().index_information())
    assert {i[1]["name"] for i in INDEXES} <= names


def test_reference_is_unique_at_database_level(app):
    ref = make_case(app)
    with app.app_context(), pytest.raises(DuplicateKeyError):
        get_cases().insert_one({"reference": ref})  # backstop even if code misbehaves


def test_unreachable_mongo_fails_fast_with_clear_message(app):
    app.config.update(USE_MOCK_MONGO=False, MONGO_URI="mongodb://127.0.0.1:1", MONGO_TIMEOUT_MS=200)
    with pytest.raises(MongoUnavailable, match="MongoDB"):
        init_mongo(app)


# reference validation
@pytest.mark.parametrize("ref,ok", [
    ("SSR-1A2B3C4D", True), ("SSR-1a2b3c4d", False), ("SSR-123", False), ("", False),
    (None, False), ({"$ne": ""}, False), ("SSR-1A2B3C4D\n", False), ("x" * 500, False),
])
def test_reference_validation(ref, ok):
    assert cases.is_valid_reference(ref) is ok


def test_nosql_operator_in_reference_is_rejected(app):
    # prevent NoSQL injection by blocking operators from reaching the database
    make_case(app)
    with app.app_context():
        assert cases.get_case({"$ne": None}) is None
        assert cases.get_case("SSR-ZZZZZZZZ") is None


# workflow rules
def test_transition_table_is_closed_set():
    assert cases.TRANSITIONS["New"] == {"In Progress", "Closed"}
    assert "New" not in cases.TRANSITIONS["Closed"]           # cannot go back to New
    assert set(cases.TRANSITIONS) == set(cases.STATUS_CHOICES)


def test_illegal_transition_refused_and_not_written(app):
    ref = make_case(app)
    with app.app_context():
        case = cases.get_case(ref)
        assert cases.change_status(case, STAFF, "Awaiting Student") is False
        assert cases.get_case(ref)["status"] == "New"


def test_status_change_is_atomic_and_adds_system_message(app):
    ref = make_case(app)
    with app.app_context():
        case = cases.get_case(ref)
        assert cases.change_status(case, STAFF, "In Progress") is True
        doc = cases.get_case(ref)
        assert doc["status"] == "In Progress" and doc["is_closed"] is False
        assert doc["messages"][-1]["author_role"] == "system"


def test_stale_status_change_loses_the_race(app):
    # reject changes if the status has already changed in the database
    ref = make_case(app)
    with app.app_context():
        stale = cases.get_case(ref)
        cases.change_status(cases.get_case(ref), STAFF, "In Progress")
        assert cases.change_status(stale, STAFF, "Closed") is False
        assert cases.get_case(ref)["status"] == "In Progress"


def test_closing_sets_flags_and_reopening_clears_them(app):
    ref = make_case(app)
    with app.app_context():
        cases.change_status(cases.get_case(ref), STAFF, "Closed")
        d = cases.get_case(ref)
        assert d["is_closed"] and d["closed_at"]
        cases.change_status(d, STAFF, "In Progress")
        d = cases.get_case(ref)
        assert not d["is_closed"] and d["closed_at"] is None


def test_claim_is_exclusive(app):
    ref = make_case(app)
    with app.app_context():
        case = cases.get_case(ref)
        assert cases.claim(case, STAFF) is True
        assert cases.claim(case, {**STAFF, "id": 4, "full_name": "Other"}) is False
        assert cases.get_case(ref)["assigned_staff_id"] == 3


def test_student_cannot_edit_after_claim(app):
    ref = make_case(app)
    with app.app_context():
        case = cases.get_case(ref)
        assert cases.student_can_edit(case)
        cases.claim(case, STAFF)
        assert not cases.student_can_edit(cases.get_case(ref))
        # prevent an outdated in-memory copy from overwriting newer database data
        assert cases.update_case(case, "Other", "Normal", "Changed subject", "Changed description text here.") is False


# data minimisation
def test_admin_view_is_allow_listed(app):
    ref = make_case(app)
    with app.app_context():
        meta = cases.get_case_meta(ref)
    assert set(meta) <= set(cases.ADMIN_PROJECTION) - {"_id"}
    for secret in ("subject_enc", "description_enc", "messages", "student_name", "student_id", "course"):
        assert secret not in meta


def test_student_copy_has_no_internal_notes(app):
    ref = make_case(app)
    with app.app_context():
        case = cases.get_case(ref)
        cases.add_message(case, STAFF, "internal only", "internal")
        cases.add_message(case, STAFF, "public reply", "student")
        raw = cases.get_case(ref)
        assert len(raw["messages"]) == 2
        user_copy = cases.load_for_student(USER, ref)
        assert [m["visibility"] for m in user_copy["messages"]] == ["student"]
        assert [m["body"] for m in cases.get_messages(raw, include_internal=False)] == ["public reply"]


def test_present_hides_ciphertext_and_decrypts(app):
    ref = make_case(app)
    with app.app_context():
        shown = cases.present(cases.get_case(ref))
    assert shown["subject"] == "A subject here" and "subject_enc" not in shown and "messages" not in shown


def test_stored_text_is_ciphertext(app):
    ref = make_case(app)
    with app.app_context():
        raw = get_cases().find_one({"reference": ref})
    assert b"subject here" not in raw["subject_enc"] and b"description" not in raw["description_enc"]


def test_search_regex_is_escaped(app):
    # treat search input like '.*' as normal text, not as a regex pattern
    make_case(app)
    with app.app_context():
        f = {"scope": "all", "status": "all", "category": "", "q": ".*"}
        rows, total = cases.list_for_staff({"id": 3}, f, 1, 20)
    assert total == 0 and rows == []


def test_stats_counts(app):
    make_case(app)
    make_case(app, priority="Urgent")
    with app.app_context():
        s = cases.stats()
    assert s["total"] == 2 and s["open"] == 2 and s["urgent"] == 1 and s["unassigned"] == 2
    assert s["by_status"] == {"New": 2}


def test_staff_summary(app):
    make_case(app)
    with app.app_context():
        s = cases.staff_summary({"id": 3})
    assert s == {"unassigned": 1, "mine": 0, "urgent": 0, "waiting": 0}
