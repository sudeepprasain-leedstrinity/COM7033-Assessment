# admin pages: manage users and view the audit log
# the overview and case list will be added in the next commit
# admins can see which cases exist but cannot read student messages
# this keeps confidential conversations private from system administrators

import sqlite3
from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from . import cases
from .audit import log_event, query_events, verify_chain
from .db import get_db
from .extensions import limiter
from .forms import (AssignForm, EmptyForm, ResetPasswordForm, RoleForm, UserCreateForm)
from .security import clean_text, hash_password, now_iso, password_problems, role_required

bp = Blueprint("admin", __name__, url_prefix="/admin")

admin_only = role_required("admin")


def _page() -> int:
    try:
        return max(1, int(request.args.get("page", 1)))
    except ValueError:
        return 1


def _pages(total: int, per_page: int) -> int:
    return max(1, -(-total // per_page))


def _user(user_id: int):
    row = get_db("users").execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if row is None:
        abort(404)
    return row


def _active_admin_count() -> int:
    return get_db("users").execute(
        "SELECT COUNT(*) FROM users WHERE role='admin' AND is_active=1").fetchone()[0]


# overview
@bp.route("/")
@admin_only
def overview():
    users_db = get_db("users")
    user_counts = {r["role"]: r["n"] for r in users_db.execute(
        "SELECT role, COUNT(*) n FROM users WHERE is_active=1 GROUP BY role")}
    recent, _ = query_events(per_page=6)
    return render_template("admin/overview.html", stats=cases.stats(), user_counts=user_counts,
                           recent=recent)


# cases
@bp.route("/cases", endpoint="cases")  # keep the admin.cases endpoint because it is used by the navigation
@admin_only
def cases_view():
    f = cases.staff_filters_from_request()
    f["archived"] = "1" if request.args.get("archived") == "1" else ""
    per_page = current_app.config["PAGE_SIZE"]
    page = _page()
    rows, total = cases.list_for_admin(f, page, per_page)
    staff = get_db("users").execute(
        "SELECT id, full_name FROM users WHERE role='staff' AND is_active=1 "
        "ORDER BY full_name").fetchall()
    assign_form = AssignForm()
    assign_form.staff_id.choices = [(s["id"], s["full_name"]) for s in staff]
    args = {k: v for k, v in f.items() if v and k != "scope"}
    return render_template("admin/cases.html", cases=rows, total=total, page=page,
                           pages=_pages(total, per_page), f=f, args=args,
                           assign_form=assign_form, action_form=EmptyForm())


@bp.route("/cases/<reference>/assign", methods=["POST"])
@admin_only
def assign(reference):
    case = cases.get_case_meta(reference) or abort(404)  # metadata only
    form = AssignForm()
    staff = get_db("users").execute(
        "SELECT * FROM users WHERE role='staff' AND is_active=1").fetchall()
    form.staff_id.choices = [(s["id"], s["full_name"]) for s in staff]
    if not form.validate_on_submit():
        flash("Choose an active staff member.", "error")
    else:
        target = next(s for s in staff if s["id"] == form.staff_id.data)
        if cases.admin_assign(case, target):
            flash(f"{reference} assigned to {target['full_name']}.", "success")
        else:
            flash("Archived cases cannot be assigned. Restore the case first.", "warning")
    return redirect(request.referrer or url_for("admin.cases"))


@bp.route("/cases/<reference>/archive", methods=["POST"])
@admin_only
def archive(reference):
    case = cases.get_case_meta(reference) or abort(404)  # metadata only
    if not EmptyForm().validate_on_submit():
        abort(400)
    restore = request.form.get("restore") == "1"
    cases.set_archived(case, archived=not restore)
    flash(f"{reference} {'restored' if restore else 'archived'}.", "success")
    return redirect(request.referrer or url_for("admin.cases"))


# users
@bp.route("/users")
@admin_only
def users():
    role = request.args.get("role", "")
    q = clean_text(request.args.get("q", ""))[:60]
    where, params = " WHERE 1=1", []
    if role in ("student", "staff", "admin"):
        where += " AND role=?"
        params.append(role)
    if q:
        where += " AND (full_name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\')"
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        params += [like, like]
    per_page = current_app.config["PAGE_SIZE"]
    page = _page()
    db = get_db("users")
    total = db.execute(f"SELECT COUNT(*) FROM users{where}", params).fetchone()[0]
    rows = db.execute(
        f"SELECT id, student_id, full_name, email, role, is_active, locked_until, "
        f"last_login_at, created_at FROM users{where} ORDER BY role, full_name LIMIT ? OFFSET ?",
        [*params, per_page, (page - 1) * per_page]).fetchall()
    args = {k: v for k, v in {"role": role, "q": q}.items() if v}
    return render_template("admin/users.html", users=rows, total=total, page=page,
                           pages=_pages(total, per_page), role=role, q=q, args=args,
                           now=now_iso())


@bp.route("/users/new", methods=["GET", "POST"])
@admin_only
@limiter.limit("20 per hour", methods=["POST"])
def user_new():
    form = UserCreateForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        name = clean_text(form.full_name.data)
        problems = password_problems(form.temp_password.data, email, name)
        if problems:
            form.temp_password.errors.extend(problems)
        else:
            try:
                db = get_db("users")
                # require the user to change their password because the admin does not know their actual password
                cur = db.execute(
                    "INSERT INTO users (full_name, email, role, password_hash, "
                    "must_change_password, created_at) VALUES (?,?,?,?,1,?)",
                    (name, email, form.role.data, hash_password(form.temp_password.data),
                     now_iso()))
                db.commit()
            except sqlite3.IntegrityError:
                form.email.errors.append("An account with this email already exists.")
            else:
                log_event("user.create", target_type="user", target_id=cur.lastrowid,
                          details=f"role={form.role.data}")
                flash(f"{form.role.data.title()} account created for {email}. They must "
                      "change the temporary password at first sign-in.", "success")
                return redirect(url_for("admin.users"))
    return render_template("admin/user_form.html", form=form), (400 if form.errors else 200)


@bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@admin_only
def user_toggle_active(user_id):
    user = _user(user_id)
    if not EmptyForm().validate_on_submit():
        abort(400)
    if user["id"] == g.user["id"]:
        flash("You cannot deactivate your own account.", "error")
    elif user["role"] == "admin" and user["is_active"] and _active_admin_count() <= 1:
        flash("At least one active administrator is required.", "error")
    else:
        new_state = 0 if user["is_active"] else 1
        db = get_db("users")
        # increasing session_version immediately ends all active sessions
        db.execute("UPDATE users SET is_active=?, session_version=session_version+1 WHERE id=?",
                   (new_state, user_id))
        db.commit()
        log_event("user.activate" if new_state else "user.deactivate",
                  target_type="user", target_id=user_id)
        flash("Account " + ("reactivated." if new_state else "deactivated."), "success")
    return redirect(request.referrer or url_for("admin.users"))


@bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@admin_only
def user_unlock(user_id):
    _user(user_id)
    if not EmptyForm().validate_on_submit():
        abort(400)
    db = get_db("users")
    db.execute("UPDATE users SET locked_until=NULL, failed_logins=0 WHERE id=?", (user_id,))
    db.commit()
    log_event("user.unlock", target_type="user", target_id=user_id)
    flash("Account unlocked.", "success")
    return redirect(request.referrer or url_for("admin.users"))


@bp.route("/users/<int:user_id>/role", methods=["POST"])
@admin_only
def user_role(user_id):
    user = _user(user_id)
    form = RoleForm()
    if not form.validate_on_submit():
        abort(400)
    new_role = form.role.data
    if user["role"] == "student" or new_role == "student":
        flash("Student accounts cannot be converted; create a staff account instead.", "error")
    elif user["id"] == g.user["id"]:
        flash("You cannot change your own role.", "error")
    elif user["role"] == "admin" and new_role != "admin" and user["is_active"] \
            and _active_admin_count() <= 1:
        flash("At least one active administrator is required.", "error")
    else:
        db = get_db("users")
        db.execute("UPDATE users SET role=?, session_version=session_version+1 WHERE id=?",
                   (new_role, user_id))
        db.commit()
        log_event("user.role", target_type="user", target_id=user_id,
                  details=f"{user['role']} -> {new_role}")
        flash("Role updated; the user has been signed out.", "success")
    return redirect(request.referrer or url_for("admin.users"))


@bp.route("/users/<int:user_id>/reset-password", methods=["POST"])
@admin_only
@limiter.limit("20 per hour", methods=["POST"])
def user_reset_password(user_id):
    user = _user(user_id)
    form = ResetPasswordForm()
    if not form.validate_on_submit():
        abort(400)
    problems = password_problems(form.temp_password.data, user["email"], user["full_name"])
    if problems:
        flash(" ".join(problems), "error")
    else:
        db = get_db("users")
        db.execute("UPDATE users SET password_hash=?, must_change_password=1, failed_logins=0, "
                   "locked_until=NULL, session_version=session_version+1 WHERE id=?",
                   (hash_password(form.temp_password.data), user_id))
        db.commit()
        log_event("user.password_reset", target_type="user", target_id=user_id)
        flash("Temporary password set. The user must change it at next sign-in.", "success")
    return redirect(request.referrer or url_for("admin.users"))


# audit
@bp.route("/audit")
@admin_only
def audit():
    action = clean_text(request.args.get("action", ""))[:30]
    outcome = request.args.get("outcome", "")
    outcome = outcome if outcome in ("success", "failure", "denied", "locked") else ""
    per_page = 25
    page = _page()
    rows, total = query_events(action_prefix=action, outcome=outcome, page=page, per_page=per_page)
    args = {k: v for k, v in {"action": action, "outcome": outcome}.items() if v}
    return render_template("admin/audit.html", rows=rows, total=total, page=page,
                           pages=_pages(total, per_page), action=action, outcome=outcome,
                           args=args, action_form=EmptyForm())


@bp.route("/audit/verify", methods=["POST"])
@admin_only
def audit_verify():
    if not EmptyForm().validate_on_submit():
        abort(400)
    ok, count, bad = verify_chain()
    log_event("audit.verify", outcome="success" if ok else "failure",
              details=f"entries={count}" + ("" if ok else f" first_bad={bad}"))
    if ok:
        flash(f"Audit log verified: {count} entries, chain intact.", "success")
    else:
        flash(f"WARNING: audit log integrity check FAILED at entry {bad}. "
              "Investigate immediately.", "error")
    return redirect(url_for("admin.audit"))
