# handle password reset tokens and send reset emails
import hashlib
import secrets
import smtplib
from datetime import timedelta
from email.message import EmailMessage

from flask import current_app

from .db import get_db
from .security import iso, now_iso, utcnow

# limit reset requests to prevent someone from flooding another user's inbox
MAX_REQUESTS_PER_HOUR = 3


def _hash(token: str) -> str:
    # create a one-way fingerprint of the token to store in the database
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def too_many_recent_requests(user_id: int) -> bool:
    # check if the account has already requested several reset links in the last hour
    since = iso(utcnow() - timedelta(hours=1))
    count = get_db("users").execute(
        "SELECT COUNT(*) FROM password_resets WHERE user_id = ? AND created_at > ?",
        (user_id, since)).fetchone()[0]
    return count >= MAX_REQUESTS_PER_HOUR


def create_token(user_id: int, ip: str | None) -> str:
    # create a new reset token for the user and return it for the email
    db = get_db("users")
    now = now_iso()
    # cancel older unused reset links so only the newest link works
    db.execute("UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
               (now, user_id))
    token = secrets.token_urlsafe(32)  # use 256 bits of random data to make the token extremely difficult to guess
    expires = iso(utcnow() + timedelta(minutes=current_app.config["RESET_TOKEN_MINUTES"]))
    db.execute(
        "INSERT INTO password_resets (user_id, token_hash, created_at, expires_at, requested_ip) "
        "VALUES (?,?,?,?,?)", (user_id, _hash(token), now, expires, ip))
    db.commit()
    return token


def find_valid_token(token: str):
    # return the user if the token is valid, unused, not expired and the account is active
    # return None if any of these checks fail
    if not token or len(token) > 100:
        return None
    row = get_db("users").execute(
        "SELECT u.*, r.id AS reset_id FROM password_resets r "
        "JOIN users u ON u.id = r.user_id "
        "WHERE r.token_hash = ? AND r.used_at IS NULL AND r.expires_at > ? AND u.is_active = 1",
        (_hash(token), now_iso())).fetchone()
    return row


def finish_reset(user_id: int, new_password_hash: str) -> None:
    # save the new password and invalidate all existing reset links
    # clear account lockouts and sign the user out from all devices
    # increase session_version so anyone using the old password loses access
    db = get_db("users")
    now = now_iso()
    db.execute(
        "UPDATE users SET password_hash = ?, must_change_password = 0, failed_logins = 0, "
        "locked_until = NULL, session_version = session_version + 1 WHERE id = ?",
        (new_password_hash, user_id))
    db.execute("UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
               (now, user_id))
    db.commit()


def send_email(to_address: str, subject: str, body: str) -> bool:
    # send a plain-text email and return True if it was sent or saved in development mode
    cfg = current_app.config
    message = EmailMessage()
    message["From"] = cfg["MAIL_FROM"]
    message["To"] = to_address
    message["Subject"] = subject
    message.set_content(body)

    # in development mode, keep the email in memory and print it to the terminal
    if not cfg.get("MAIL_SERVER"):
        outbox = current_app.extensions.setdefault("dev_outbox", [])
        outbox.append({"to": to_address, "subject": subject, "body": body})
        del outbox[:-50]  # keep only the latest 50 so memory cannot grow forever
        current_app.logger.warning("DEV MODE EMAIL (no MAIL_SERVER set)\nTo: %s\n%s\n%s",
                                   to_address, subject, body)
        return True

    # in real mode, connect to the SMTP server to send the email
    try:
        with smtplib.SMTP(cfg["MAIL_SERVER"], cfg["MAIL_PORT"], timeout=10) as smtp:
            if cfg["MAIL_USE_TLS"]:
                smtp.starttls()  # encrypt the connection before logging in
            if cfg.get("MAIL_USERNAME"):
                smtp.login(cfg["MAIL_USERNAME"], cfg["MAIL_PASSWORD"])
            smtp.send_message(message)
        return True
    except (smtplib.SMTPException, OSError):
        # do not log the email body because it contains the password reset link
        current_app.logger.exception("Could not send email to a user")
        return False
