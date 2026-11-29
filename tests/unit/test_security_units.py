# test the security helper functions for SR-01, SR-08, SR-11 and SR-12

import sqlite3

import pytest
from cryptography.fernet import Fernet

from app.audit import log_event, verify_chain
from app.db import connect
from tests.conftest import require_module
from app.security import (clean_text, decrypt_text, encrypt_text, hash_password,
                          password_problems, verify_password)


# passwords SR-01
def test_hash_is_argon2id_and_verifies():
    h = hash_password("a long enough passphrase")
    assert h.startswith("$argon2id$")
    assert verify_password(h, "a long enough passphrase")
    assert not verify_password(h, "wrong")


def test_hash_is_salted():
    assert hash_password("same password here") != hash_password("same password here")


def test_verify_handles_garbage_hash():
    assert verify_password("not-a-hash", "x") is False


@pytest.mark.parametrize("pw,fragment", [
    ("short", "at least 12"),
    ("password123", "at least 12"),
    ("aaaaaaaaaaaaaaaa", "common or too repetitive"),
    ("x" * 129, "no more than 128"),
])
def test_weak_passwords_rejected(pw, fragment):
    assert any(fragment in p for p in password_problems(pw))


def test_password_must_not_contain_identity():
    assert password_problems("alice.archer-is-great", "alice.archer@uni.test", "Alice Archer")
    assert password_problems("my name is archer ok", "x@uni.test", "Alice Archer")


def test_good_passphrase_accepted():
    assert password_problems("correct horse battery staple", "a@b.test", "Zed Q") == []


# encryption SR-08
def test_encrypt_roundtrip_and_not_plaintext(app):
    with app.app_context():
        token = encrypt_text("private wellbeing detail")
        assert b"private" not in token
        assert decrypt_text(token) == "private wellbeing detail"


def test_encryption_nondeterministic(app):
    with app.app_context():
        assert encrypt_text("same") != encrypt_text("same")


def test_tampered_ciphertext_does_not_crash(app):
    with app.app_context():
        token = bytearray(encrypt_text("secret"))
        token[10] ^= 1
        assert decrypt_text(bytes(token)) == "[content unavailable]"


def test_key_rotation_old_data_still_readable(app):
    # keep old encrypted data readable after changing the encryption key
    with app.app_context():
        old_key = app.config["FIELD_KEYS"]
        token = encrypt_text("before rotation")
        app.config["FIELD_KEYS"] = Fernet.generate_key().decode() + "," + old_key
        assert decrypt_text(token) == "before rotation"
        # use the first key for all new writes
        new_token = encrypt_text("after rotation")
        app.config["FIELD_KEYS"] = old_key  # old key alone cannot read new data
        assert decrypt_text(new_token) == "[content unavailable]"


# cleaning SR-11
def test_clean_text_strips_control_chars_and_whitespace():
    assert clean_text("  hi\x00 there\x07 ") == "hi there"
    assert clean_text(None) == ""
    assert clean_text("a\r\nb") == "a\nb"


# audit log SR-12
def test_audit_chain_valid_after_events(app):
    with app.app_context():
        for i in range(5):
            log_event("test.event", target_id=i, details="x")
        ok, count, bad = verify_chain()
        assert ok and count == 5 and bad is None


def test_audit_rejects_update_and_delete(app):
    with app.app_context():
        log_event("test.event")
        conn = connect("users")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("UPDATE audit_log SET action='hacked'")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM audit_log")
        conn.close()


def test_audit_detects_tampering_even_if_triggers_removed(app):
    # check that the HMAC chain detects changes made directly to the database
    # even if an attacker removes the triggers and edits a row
    # the HMAC key is stored outside the database for extra protection
    with app.app_context():
        for i in range(3):
            log_event("test.event", target_id=i)
        conn = connect("users")
        conn.execute("DROP TRIGGER audit_no_update")
        conn.execute("UPDATE audit_log SET outcome='success', action='edited' WHERE id=2")
        conn.commit()
        conn.close()
        ok, _count, bad = verify_chain()
        assert not ok and bad == 2


def test_audit_detects_deleted_entry(app):
    with app.app_context():
        for i in range(3):
            log_event("test.event", target_id=i)
        conn = connect("users")
        conn.execute("DROP TRIGGER audit_no_delete")
        conn.execute("DELETE FROM audit_log WHERE id=2")
        conn.commit()
        conn.close()
        ok, _c, bad = verify_chain()
        assert not ok and bad == 3


# secret loading SR-17
def test_secrets_generated_when_not_supplied(tmp_path, monkeypatch):
    # check that production creates real secrets, saves them securely outside tracked project files and reuses them on restart
    require_module("auth")
    import os
    from app import create_app
    for name in ("SECRET_KEY", "FIELD_KEYS", "AUDIT_HMAC_KEY"):
        monkeypatch.delenv(name, raising=False)
    cfg = {"TESTING": True, "INSTANCE_DIR": str(tmp_path), "RATELIMIT_ENABLED": False,
           "USE_MOCK_MONGO": True}
    first = create_app(dict(cfg))
    assert first.config["SECRET_KEY"] and first.config["FIELD_KEYS"] and first.config["AUDIT_HMAC_KEY"]
    key_file = tmp_path / "secret_key.key"
    
    assert key_file.exists()

    if os.name == "posix":
        assert (os.stat(key_file).st_mode & 0o077) == 0
    again = create_app(dict(cfg))                       # restart keeps data readable
    assert again.config["FIELD_KEYS"] == first.config["FIELD_KEYS"]
    assert again.test_client().get("/login").status_code == 200   # CSRF needs SECRET_KEY


# two databases (design)
def test_security_data_in_sqlite_and_cases_in_mongodb(app):
    # check that user and audit data are stored in SQLite and cases are stored in MongoDB
    # make sure no old cases table remains in SQLite
    import sqlite3
    from pathlib import Path
    from app.db import CASES_COLLECTION
    folder = Path(app.config["INSTANCE_DIR"])
    assert sorted(p.name for p in folder.glob("*.db")) == ["users.db"]

    conn = sqlite3.connect(folder / "users.db")
    try:
        tables = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}
    finally:
        conn.close()
    assert tables == {"users", "password_resets", "audit_log"}

    # check that the MongoDB collection exists and has a unique index on the case reference
    with app.app_context():
        from app.db import get_cases
        assert get_cases().name == CASES_COLLECTION
        assert "uniq_reference" in get_cases().index_information()
