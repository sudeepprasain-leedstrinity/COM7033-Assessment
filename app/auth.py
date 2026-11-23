# handle user registration, login, logout and password changes
# hash passwords and use safe error messages to protect account information
# renew sessions after login and record important actions in the audit log

import sqlite3
from datetime import timedelta
from urllib.parse import urlparse

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, session, url_for

from .audit import log_event
from .db import get_db
from .extensions import limiter
from .forms import (ChangePasswordForm, ForgotPasswordForm, LoginForm, RegisterForm,
                     SetNewPasswordForm)
from .security import (DUMMY_HASH, clean_text, hash_password, iso, login_required,
                        needs_rehash, now_iso, password_problems, start_session, utcnow,
                        verify_password)
from . import reset


bp = Blueprint("auth", __name__)

GENERIC_LOGIN_ERROR = "Incorrect email or password, or the account is temporarily locked."


def _safe_next(target: str | None) -> str | None:
    # allow only same-site redirects to prevent open redirect attacks
    if not target:
        return None
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/") or target.startswith("//") \
            or "\\" in target:
        return None
    return target


def home_for(user) -> str:
    # redirect signed-in users to their role-specific dashboard
    # show the privacy page if their dashboard is not available yet, avoiding redirect loops
    endpoint = {"student": "student.dashboard", "staff": "staff.queue",
                "admin": "admin.overview"}[user["role"]]
    return url_for(endpoint if endpoint in current_app.view_functions else "main.privacy")


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def register():
    if g.user:
        return redirect(home_for(g.user))
    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        name = clean_text(form.full_name.data)
        domains = current_app.config["STUDENT_EMAIL_DOMAINS"]
        problems = password_problems(form.password.data, email, name)
        if domains and email.split("@")[-1] not in domains:
            form.email.errors.append("Please use your university email address.")
        elif problems:
            form.password.errors.extend(problems)
        else:
            try:
                db = get_db("users")
                db.execute(
                    "INSERT INTO users (student_id, full_name, email, course, role, "
                    "password_hash, created_at) VALUES (?,?,?,?,?,?,?)",
                    # always assign the student role to prevent users from changing their role through the form
                    (form.student_id.data.upper(), name, email,
                     clean_text(form.course.data), "student",
                     hash_password(form.password.data), now_iso()),
                )
                db.commit()
            except sqlite3.IntegrityError:
                # show the same message whether the email or student ID already exists
                log_event("auth.register", outcome="failure", details="duplicate identity")
                flash("We could not create an account with those details. If you already "
                      "have an account, please sign in.", "error")
                return render_template("auth/register.html", form=form), 400
            log_event("auth.register", target_type="user", outcome="success",
                      details="student self-registration")
            flash("Account created. Please sign in.", "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form), (400 if form.errors else 200)


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if g.user:
        return redirect(home_for(g.user))
    form = LoginForm()
    if form.validate_on_submit():
        db = get_db("users")
        email = form.email.data.strip().lower()
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        password = form.password.data

        if user is None:
            verify_password(DUMMY_HASH, password)  # equalise timing
            log_event("auth.login", outcome="failure", details="unknown account")
            flash(GENERIC_LOGIN_ERROR, "error")
            return render_template("auth/login.html", form=form), 401

        locked = user["locked_until"] and user["locked_until"] > now_iso()
        valid = verify_password(user["password_hash"], password)
        if locked or not user["is_active"] or not valid:
            if locked:
                log_event("auth.login", target_type="user", target_id=user["id"],
                          outcome="locked", actor_id=user["id"], actor_role=user["role"])
            else:
                _record_failure(db, user)
            flash(GENERIC_LOGIN_ERROR, "error")
            return render_template("auth/login.html", form=form), 401

        # reset failed login counters and update password hash settings if needed
        new_hash = hash_password(password) if needs_rehash(user["password_hash"]) else user["password_hash"]
        db.execute("UPDATE users SET failed_logins=0, locked_until=NULL, last_login_at=?, "
                   "password_hash=? WHERE id=?", (now_iso(), new_hash, user["id"]))
        db.commit()
        start_session(user)  # session fixation defence
        g.user = user
        log_event("auth.login", target_type="user", target_id=user["id"], outcome="success")
        return redirect(_safe_next(request.args.get("next")) or home_for(user))
    return render_template("auth/login.html", form=form), (400 if form.errors else 200)


def _record_failure(db, user) -> None:
    # count failed login attempts and temporarily lock the account after reaching the limit
    # automatically remove the lock after some time to prevent permanent account lockout
    count = user["failed_logins"] + 1
    cfg = current_app.config
    if count >= cfg["MAX_FAILED_LOGINS"]:
        until = iso(utcnow() + timedelta(minutes=cfg["LOCKOUT_MINUTES"]))
        db.execute("UPDATE users SET failed_logins=0, locked_until=? WHERE id=?", (until, user["id"]))
        log_event("auth.lockout", target_type="user", target_id=user["id"], outcome="locked",
                  actor_id=user["id"], actor_role=user["role"])
    else:
        db.execute("UPDATE users SET failed_logins=? WHERE id=?", (count, user["id"]))
    db.commit()
    log_event("auth.login", target_type="user", target_id=user["id"], outcome="failure",
              actor_id=user["id"], actor_role=user["role"])

# use POST and CSRF protection to prevent logout through links or images
@bp.route("/logout", methods=["POST"])  
@login_required
def logout():
    log_event("auth.logout", target_type="user", target_id=g.user["id"])
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("main.index"))


@bp.route("/account/password", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per hour", methods=["POST"])
def change_password():
    form = ChangePasswordForm()
    if form.validate_on_submit():
        user = g.user
        if not verify_password(user["password_hash"], form.current_password.data):
            log_event("auth.password_change", target_type="user", target_id=user["id"],
                      outcome="failure", details="wrong current password")
            form.current_password.errors.append("Current password is incorrect.")
        else:
            problems = password_problems(form.new_password.data, user["email"], user["full_name"])
            if form.new_password.data == form.current_password.data:
                problems.append("Choose a password you have not used just now.")
            if problems:
                form.new_password.errors.extend(problems)
            else:
                db = get_db("users")
                # increase session_version to sign out the user from all other devices
                db.execute("UPDATE users SET password_hash=?, must_change_password=0, "
                           "session_version=session_version+1 WHERE id=?",
                           (hash_password(form.new_password.data), user["id"]))
                db.commit()
                fresh = db.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
                start_session(fresh)
                g.user = fresh
                log_event("auth.password_change", target_type="user", target_id=user["id"])
                flash("Your password has been changed.", "success")
                return redirect(home_for(fresh))
    return render_template("auth/change_password.html", form=form), (400 if form.errors else 200)



# forgot password: allow users to request a reset link and then choose a new password

RESET_REQUEST_MESSAGE = ("If an account exists for that email address, we have sent a link to "
                         "reset the password. It works once and expires in "
                         "{minutes} minutes.")


def _reset_link(token: str) -> str:
    # create the full reset link for the email
    # use the configured website address to prevent fake links through a changed Host header
    path = url_for("auth.reset_password", token=token)
    base = current_app.config["APP_BASE_URL"]
    return f"{base}{path}" if base else url_for("auth.reset_password", token=token, _external=True)


@bp.route("/forgot-password", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])  # stops mass-requesting resets
def forgot_password():
    # collect the user's email and send a password reset link
    if g.user:
        return redirect(url_for("auth.change_password"))
    form = ForgotPasswordForm()
    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = get_db("users").execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user is None or not user["is_active"]:
            # use the same message whether the email address is registered or not
            log_event("auth.reset_request", outcome="failure", details="unknown or inactive account")
        elif reset.too_many_recent_requests(user["id"]):
            log_event("auth.reset_request", target_type="user", target_id=user["id"],
                      outcome="denied", actor_id=user["id"], actor_role=user["role"],
                      details="too many requests")
        else:
            token = reset.create_token(user["id"], request.remote_addr)
            minutes = current_app.config["RESET_TOKEN_MINUTES"]
            reset.send_email(
                user["email"], "Reset your Student Support password",
                f"Hello {user['full_name']},\n\n"
                f"Use this link to choose a new password (valid for {minutes} minutes, one use):\n"
                f"{_reset_link(token)}\n\n"
                "If you did not ask for this, you can ignore this email; your password has not "
                "been changed.\n")
            log_event("auth.reset_request", target_type="user", target_id=user["id"],
                      actor_id=user["id"], actor_role=user["role"])
        flash(RESET_REQUEST_MESSAGE.format(minutes=current_app.config["RESET_TOKEN_MINUTES"]),
              "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/forgot_password.html", form=form), (400 if form.errors else 200)


@bp.route("/reset-password/<token>", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])  # stops guessing tokens
def reset_password(token):
    # use the emailed link to let the user choose a new password
    user = reset.find_valid_token(token)
    if user is None:
        log_event("auth.reset_complete", outcome="failure", details="invalid or expired link")
        flash("That reset link is invalid or has expired. Please request a new one.", "error")
        return redirect(url_for("auth.forgot_password"))

    form = SetNewPasswordForm()
    if form.validate_on_submit():
        problems = password_problems(form.new_password.data, user["email"], user["full_name"])
        if problems:
            form.new_password.errors.extend(problems)
        else:
            reset.finish_reset(user["id"], hash_password(form.new_password.data))
            log_event("auth.reset_complete", target_type="user", target_id=user["id"],
                      actor_id=user["id"], actor_role=user["role"])
            flash("Your password has been reset. Please sign in with the new password.", "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/reset_password.html", form=form, token=token), \
        (400 if form.errors else 200)
