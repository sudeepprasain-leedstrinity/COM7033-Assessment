# test small helper functions for email, password reset tokens, forms, filters and configuration

import re
from datetime import timedelta

import pytest

from app.forms import CaseForm, RegisterForm
from app import reset
from app.security import clean_text, iso, utcnow
from app.db import get_db
from tests.conftest import make_user


# text cleaning
@pytest.mark.parametrize("raw,expected", [
    ("  hello  ", "hello"), ("a\x00b\x07c", "abc"), ("line1\r\nline2", "line1\nline2"),
    (None, ""), ("e\u0301", "\u00e9"),   # NFC normalisation
])
def test_clean_text(raw, expected):
    assert clean_text(raw) == expected


# mailer
def test_dev_mailer_captures_without_sending(app):
    with app.app_context():
        app.config["MAIL_SERVER"] = None
        assert reset.send_email("a@b.test", "Subject", "Body") is True
        assert app.extensions["dev_outbox"][-1] == {"to": "a@b.test", "subject": "Subject", "body": "Body"}


def test_dev_outbox_is_bounded(app):
    with app.app_context():
        app.config["MAIL_SERVER"] = None
        for i in range(60):
            reset.send_email("a@b.test", f"s{i}", "b")
        assert len(app.extensions["dev_outbox"]) == 50


def test_smtp_failure_returns_false_not_exception(app, monkeypatch):
    import smtplib
    app.config.update(MAIL_SERVER="smtp.invalid", MAIL_USERNAME="")
    monkeypatch.setattr(smtplib, "SMTP", lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
    with app.app_context():
        assert reset.send_email("a@b.test", "s", "b") is False


# reset tokens
def test_reset_token_is_stored_hashed_and_single_use(app):
    uid = make_user(app, "student", "t@uni.test", "Tom Test", "S2000001")
    with app.app_context():
        token = reset.create_token(uid, "127.0.0.1")
        stored = get_db("users").execute("SELECT token_hash FROM password_resets").fetchone()[0]
        assert token not in stored and len(stored) == 64
        assert reset.find_valid_token(token)["id"] == uid
        reset.finish_reset(uid, "newhash")
        assert reset.find_valid_token(token) is None


def test_new_token_cancels_old_one(app):
    uid = make_user(app, "student", "t2@uni.test", "Tina Test", "S2000002")
    with app.app_context():
        first = reset.create_token(uid, None)
        second = reset.create_token(uid, None)
        assert reset.find_valid_token(first) is None
        assert reset.find_valid_token(second) is not None


def test_expired_token_rejected(app):
    uid = make_user(app, "student", "t3@uni.test", "Tara Test", "S2000003")
    with app.app_context():
        token = reset.create_token(uid, None)
        db = get_db("users")
        db.execute("UPDATE password_resets SET expires_at=?", (iso(utcnow() - timedelta(minutes=1)),))
        db.commit()
        assert reset.find_valid_token(token) is None


@pytest.mark.parametrize("bad", ["", None, "x" * 101])
def test_garbage_tokens_rejected(app, bad):
    with app.app_context():
        assert reset.find_valid_token(bad) is None


# forms
def test_case_form_validation(app):
    with app.test_request_context(method="POST", data={"category": "Hacking", "priority": "Normal",
                                                       "subject": "ok subject", "description": "short"}):
        form = CaseForm(meta={"csrf": False})
        assert not form.validate()
        assert "category" in form.errors and "description" in form.errors and "consent" in form.errors


def test_register_form_rejects_bad_student_id(app):
    with app.test_request_context(method="POST", data={"full_name": "Al Al", "student_id": "!!", "course": "BSc",
                                                       "email": "a@b.test", "password": "x", "confirm": "y"}):
        form = RegisterForm(meta={"csrf": False})
        assert not form.validate() and "student_id" in form.errors and "confirm" in form.errors


# config
def test_secure_defaults(app):
    cfg = app.config
    assert cfg["SESSION_COOKIE_HTTPONLY"] and cfg["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert cfg["MAX_CONTENT_LENGTH"] <= 64 * 1024 and cfg["DEBUG"] is False
