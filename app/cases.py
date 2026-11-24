# handle support case rules and access permissions for each user role
# students can only see their own cases, without staff-only notes
# staff can see unassigned cases and their own assigned cases
# staff must take ownership of a case before making changes
# admins can only access case metadata
# use validated values when building queries to prevent unsafe MongoDB queries
import re
import secrets

from flask import abort, request
from pymongo import ASCENDING, DESCENDING
from pymongo.errors import DuplicateKeyError

from .db import get_cases
from .audit import log_event
from .security import clean_text, decrypt_text, encrypt_text, now_iso

REFERENCE_RE = re.compile(r"^SSR-[0-9A-F]{8}$")
CATEGORY_CHOICES = ("Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other")
STATUS_CHOICES = ("New", "In Progress", "Awaiting Student", "Closed")

# define which status changes are allowed for each current status
# reject any status change that is not listed here
TRANSITIONS = {
    "New": {"In Progress", "Closed"},
    "In Progress": {"Awaiting Student", "Closed"},
    "Awaiting Student": {"In Progress", "Closed"},
    "Closed": {"In Progress"},  # reopen
}
OPEN_STATUSES = ("New", "In Progress", "Awaiting Student")

# return all case details except MongoDB's internal _id field for students and staff
FULL_PROJECTION = {"_id": 0}

# define which fields admins can see
# hide case details, messages and student information to keep roles separate
ADMIN_PROJECTION = {
    "_id": 0, "reference": 1, "category": 1, "priority": 1, "status": 1,
    "assigned_staff_id": 1, "assigned_staff_name": 1, "is_archived": 1,
    "submitted_at": 1, "updated_at": 1,
}


# helpers
def new_reference() -> str:
    # generate a random reference for each case to prevent people from guessing case numbers
    while True:
        ref = "SSR-" + secrets.token_hex(4).upper()
        if get_cases().find_one({"reference": ref}, {"_id": 1}) is None:
            return ref


def is_valid_reference(reference: str | None) -> bool:
    # check that the reference follows the exact SSR-XXXXXXXX format
    # use fullmatch to reject extra characters, including a trailing newline
    return isinstance(reference, str) and REFERENCE_RE.fullmatch(reference) is not None


def get_case(reference: str | None, projection: dict | None = None):
    # return the raw case document or None if it does not exist
    # use load_* helpers for access checks, or get_case_meta for admins
    if not is_valid_reference(reference):
        return None
    return get_cases().find_one({"reference": reference}, projection or FULL_PROJECTION)


def get_case_meta(reference: str | None):
    # return only case metadata for admins
    return get_case(reference, ADMIN_PROJECTION)


def _deny(case_ref: str):
    # return 404 instead of 403 for cases the user cannot access to avoid revealing that they exist
    log_event("access.denied", target_type="case", target_id=case_ref, outcome="denied")
    abort(404)


def _visible_messages(case: dict, include_internal: bool) -> list[dict]:
    # return the messages the user is allowed to see
    # hide internal notes unless they are specifically requested
    msgs = case.get("messages") or []
    if include_internal:
        return list(msgs)
    return [m for m in msgs if m.get("visibility") == "student"]


def load_for_student(user, reference):
    # return the student's own case or 404 if it does not exist
    # remove staff-only notes before returning the case to prevent them from being exposed
    case = get_case(reference)
    if case is None or case["student_user_id"] != user["id"] or case["is_archived"]:
        _deny(reference)
    case["messages"] = _visible_messages(case, include_internal=False)
    return case


def staff_can_access(user, case) -> bool:
    # staff can only see unassigned cases and cases assigned to them
    # archived cases are hidden from staff
    return (not case["is_archived"]
            and (case["assigned_staff_id"] is None or case["assigned_staff_id"] == user["id"]))


def load_for_staff(user, reference):
    case = get_case(reference)
    if case is None or not staff_can_access(user, case):
        _deny(reference)
    return case


def require_owner(user, case):
    # staff can only make changes to cases they have claimed
    # this ensures each case has a responsible staff member
    if case["assigned_staff_id"] != user["id"]:
        abort(403)


def present(case) -> dict:
    # convert the case document into a dictionary with decrypted subject and description
    # leave encrypted data and raw messages out of the result
    d = {k: v for k, v in case.items() if k not in ("subject_enc", "description_enc", "messages")}
    d["subject"] = decrypt_text(case["subject_enc"])
    d["description"] = decrypt_text(case["description_enc"])
    return d


def present_row_subject(case) -> dict:
    # decrypt only the subject for case list pages
    d = {k: v for k, v in case.items() if k not in ("subject_enc", "description_enc", "messages")}
    d["subject"] = decrypt_text(case["subject_enc"])
    return d


def _message_doc(user, body, visibility, role=None) -> dict:
    # create a new message for the case and encrypt its content
    return {
        "author_user_id": user["id"], "author_name": user["full_name"],
        "author_role": role or user["role"], "visibility": visibility,
        "body_enc": encrypt_text(clean_text(body)), "created_at": now_iso(),
    }


# student
def create_case(user, category, priority, subject, description) -> str:
    # create a new case for a student and return its reference
    ts = now_iso()
    for _ in range(5):  # a duplicate reference is very unlikely, but the unique database index prevents it
        ref = new_reference()
        doc = {
            "reference": ref, "student_user_id": user["id"], "student_id": user["student_id"],
            "student_name": user["full_name"], "course": user["course"],
            "category": category, "priority": priority,
            "subject_enc": encrypt_text(clean_text(subject)),
            "description_enc": encrypt_text(clean_text(description)),
            "status": "New", "assigned_staff_id": None, "assigned_staff_name": None,
            "consent_given": True, "is_archived": False, "is_closed": False,
            "submitted_at": ts, "updated_at": ts, "closed_at": None, "messages": [],
        }
        try:
            get_cases().insert_one(doc)
        except DuplicateKeyError:
            continue
        log_event("case.create", target_type="case", target_id=ref, details=f"category={category}")
        return ref
    raise RuntimeError("Could not allocate a unique case reference")


def student_can_edit(case) -> bool:
    # students can only edit cases that are still New and have not been assigned to anyone
    return (case["status"] == "New" and case["assigned_staff_id"] is None
            and not case["is_archived"])


def update_case(case, category, priority, subject, description) -> bool:
    # update a case that is still New and unassigned
    # check the conditions in the database query to prevent conflicts if staff claim the case at the same time
    res = get_cases().update_one(
        {"reference": case["reference"], "status": "New", "assigned_staff_id": None,
         "is_archived": False},
        {"$set": {"category": category, "priority": priority,
                  "subject_enc": encrypt_text(clean_text(subject)),
                  "description_enc": encrypt_text(clean_text(description)),
                  "updated_at": now_iso()}},
    )
    if res.matched_count:
        log_event("case.edit", target_type="case", target_id=case["reference"])
    return bool(res.matched_count)


def list_for_student(user_id):
    # show the student's own active cases, with open cases first and recently updated cases at the top
    cur = get_cases().find({"student_user_id": user_id, "is_archived": False}, FULL_PROJECTION)
    cur = cur.sort([("is_closed", ASCENDING), ("updated_at", DESCENDING)])
    return [present_row_subject(c) for c in cur]


# messages
def get_messages(case: dict, include_internal: bool) -> list[dict]:
    # decrypt the case conversation and show only messages the user is allowed to see
    # filter internal notes here as an extra layer of protection
    out = []
    for m in _visible_messages(case, include_internal):
        d = {k: v for k, v in m.items() if k != "body_enc"}
        d["body"] = decrypt_text(m["body_enc"])
        out.append(d)
    return out


def add_message(case, user, body, visibility, role=None) -> None:
    # add a new message or internal note to the case conversation
    msg = _message_doc(user, body, visibility, role)
    update = {"$push": {"messages": msg}}
    # internal notes do not affect what students see, so they do not update the case activity time
    if visibility == "student":
        update["$set"] = {"updated_at": msg["created_at"]}
    get_cases().update_one({"reference": case["reference"]}, update)
    action = "case.note" if visibility == "internal" else "case.message"
    log_event(action, target_type="case", target_id=case["reference"])


def student_reply(case, user, body) -> None:
    # add a reply from the student and move the case back to In Progress if staff were waiting
    if case["status"] == "Closed":
        abort(403)
    add_message(case, user, body, "student")
    if case["status"] == "Awaiting Student":
        get_cases().update_one(
            {"reference": case["reference"], "status": "Awaiting Student"},
            {"$set": {"status": "In Progress", "updated_at": now_iso()}})
        log_event("case.status", target_type="case", target_id=case["reference"],
                  details="Awaiting Student -> In Progress (student reply)")


def withdraw(case, user) -> None:
    # close the case when a student withdraws a request instead of deleting it
    if case["status"] == "Closed":
        abort(403)
    _set_status(case, user, "Closed", system_text="Request withdrawn by the student.")


# staff
def _set_status(case, user, new_status, system_text=None) -> bool:
    # update the case status and add a system message in one database operation
    # check that the status has not changed in the meantime to prevent conflicts
    # return False if another user has already changed the status
    ts = now_iso()
    text = system_text or f"Status changed from {case['status']} to {new_status}."
    res = get_cases().update_one(
        {"reference": case["reference"], "status": case["status"]},
        {"$set": {"status": new_status, "updated_at": ts, "is_closed": new_status == "Closed",
                  "closed_at": ts if new_status == "Closed" else None},
         "$push": {"messages": _message_doc(user, text, "student", role="system")}},
    )
    if not res.matched_count:
        return False
    log_event("case.status", target_type="case", target_id=case["reference"],
              details=f"{case['status']} -> {new_status}")
    return True


def change_status(case, user, new_status) -> bool:
    # change the case status for staff if the status change is allowed
    if new_status not in TRANSITIONS.get(case["status"], set()):
        log_event("case.status", target_type="case", target_id=case["reference"],
                  outcome="denied", details=f"illegal {case['status']} -> {new_status}")
        return False
    return _set_status(case, user, new_status)


def claim(case, user) -> bool:
    # claim a case only if another staff member has not already claimed it
    res = get_cases().update_one(
        {"reference": case["reference"], "assigned_staff_id": None, "is_archived": False},
        {"$set": {"assigned_staff_id": user["id"], "assigned_staff_name": user["full_name"],
                  "updated_at": now_iso()}})
    if res.matched_count != 1:
        return False
    if case["status"] == "New":
        _set_status(case, user, "In Progress",
                    system_text=f"Your request has been picked up by {user['full_name']}.")
    log_event("case.claim", target_type="case", target_id=case["reference"])
    return True


def release(case, user) -> None:
    # return a case to the shared queue so another staff member can claim it
    # only the staff member currently assigned to the case can do this
    get_cases().update_one(
        {"reference": case["reference"], "assigned_staff_id": user["id"]},
        {"$set": {"assigned_staff_id": None, "assigned_staff_name": None,
                  "updated_at": now_iso()}})
    log_event("case.release", target_type="case", target_id=case["reference"])


def staff_filters_from_request():
    # read queue filters from the URL and allow only approved values
    args = request.args
    return {
        "scope": args.get("scope") if args.get("scope") in ("mine", "unassigned", "all") else "all",
        "status": args.get("status", "") if args.get("status") in ("all", *STATUS_CHOICES) else "",
        "category": args.get("category", "") if args.get("category") in CATEGORY_CHOICES else "",
        "q": clean_text(args.get("q", ""))[:40],
    }


def _status_condition(status: str) -> dict | None:
    # build the status filter ('' = all open statuses, 'all' = every status)
    if status == "all":
        return None
    if status:
        return {"status": status}
    return {"status": {"$in": list(OPEN_STATUSES)}}


def _prefix_regex(text: str) -> dict:
    # match text that starts with the given value, ignoring case
    # re.escape() prevents special regex characters from changing the pattern
    # the start anchor helps MongoDB use indexes and avoids unsafe regex patterns
    return {"$regex": "^" + re.escape(text.upper())}


def list_for_staff(user, f, page, per_page):
    # get the staff queue with allowed cases and filters, showing urgent cases first
    # return the cases and total count
    conds: list[dict] = [{"is_archived": False}]
    if f["scope"] == "mine":
        conds.append({"assigned_staff_id": user["id"]})
    elif f["scope"] == "unassigned":
        conds.append({"assigned_staff_id": None})
    else:  # show only unassigned cases or cases assigned to me
        conds.append({"$or": [{"assigned_staff_id": None}, {"assigned_staff_id": user["id"]}]})
    status_cond = _status_condition(f["status"])
    if status_cond:
        conds.append(status_cond)
    if f["category"]:
        conds.append({"category": f["category"]})
    if f["q"]:  # subject is encrypted, so search only checks the case reference and student ID
        rx = _prefix_regex(f["q"])
        conds.append({"$or": [{"reference": rx}, {"student_id": rx}]})
    query = {"$and": conds}
    coll = get_cases()
    total = coll.count_documents(query)
    cur = (coll.find(query, FULL_PROJECTION)
           .sort([("priority", DESCENDING), ("is_closed", ASCENDING), ("updated_at", DESCENDING)])
           .skip((page - 1) * per_page).limit(per_page))
    return [present_row_subject(c) for c in cur], total


def staff_summary(user) -> dict:
    # get four summary counts for the staff queue, showing only cases this user can access
    coll = get_cases()
    base = {"is_archived": False, "is_closed": False}
    mine = {**base, "assigned_staff_id": user["id"]}
    return {
        "unassigned": coll.count_documents({**base, "assigned_staff_id": None}),
        "mine": coll.count_documents(mine),
        "urgent": coll.count_documents(
            {**base, "priority": "Urgent",
             "$or": [{"assigned_staff_id": None}, {"assigned_staff_id": user["id"]}]}),
        "waiting": coll.count_documents({**mine, "status": "Awaiting Student"}),
    }


# admin
def list_for_admin(f, page, per_page):
    # return only approved metadata fields, leaving out user details and encrypted data
    conds: list[dict] = [{"is_archived": f.get("archived") == "1"}]
    status_cond = _status_condition(f["status"])
    if status_cond:
        conds.append(status_cond)
    if f["category"]:
        conds.append({"category": f["category"]})
    if f["q"]:
        conds.append({"reference": _prefix_regex(f["q"])})
    query = {"$and": conds}
    coll = get_cases()
    total = coll.count_documents(query)
    cur = (coll.find(query, ADMIN_PROJECTION)
           .sort([("priority", DESCENDING), ("updated_at", DESCENDING)])
           .skip((page - 1) * per_page).limit(per_page))
    return list(cur), total


def admin_assign(case, staff_user) -> bool:
    # let an admin assign an active staff member to a case
    # archived cases must be restored before they can be assigned
    # check the case status in the database filter to prevent assigning archived cases
    res = get_cases().update_one(
        {"reference": case["reference"], "is_archived": False},
        {"$set": {"assigned_staff_id": staff_user["id"],
                  "assigned_staff_name": staff_user["full_name"], "updated_at": now_iso()}})
    if res.matched_count:
        log_event("case.assign", target_type="case", target_id=case["reference"],
                  details=f"assigned_to_user={staff_user['id']}")
    return bool(res.matched_count)


def set_archived(case, archived: bool) -> None:
    # hide or restore a case without permanently deleting it
    get_cases().update_one({"reference": case["reference"]},
                           {"$set": {"is_archived": archived, "updated_at": now_iso()}})
    log_event("case.archive" if archived else "case.restore", target_type="case",
              target_id=case["reference"])


def _count_by(field: str, match: dict) -> dict:
    # count the number of cases for each value in a field using MongoDB aggregation
    pipeline = [{"$match": match}, {"$group": {"_id": "$" + field, "n": {"$sum": 1}}}]
    return {row["_id"]: row["n"] for row in get_cases().aggregate(pipeline)}


def stats() -> dict:
    # get counts for the admin dashboard without returning any case details
    coll = get_cases()
    active = {"is_archived": False}
    open_q = {"is_archived": False, "is_closed": False}
    return {
        "by_status": _count_by("status", active),
        "by_category": _count_by("category", active),
        "open": coll.count_documents(open_q),
        "urgent": coll.count_documents({**open_q, "priority": "Urgent"}),
        "unassigned": coll.count_documents({**open_q, "assigned_staff_id": None}),
        "total": coll.count_documents(active),
    }
