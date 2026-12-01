# shared pytest fixtures for all tests
# each test gets a fresh temporary folder so real application data is never affected
import importlib.util

import pytest
from cryptography.fernet import Fernet

from app import create_app
from app.db import get_db
from app.security import hash_password, now_iso


def require_module(*names):
    
    for name in names:
        if importlib.util.find_spec(f"app.{name}") is None:
            pytest.skip(f"module 'app.{name}' is not added yet")


PASSWORD = "correct horse battery staple"


@pytest.fixture(scope="session", autouse=True)
def fast_password_hashing():
    # use faster Argon2 settings in tests so the test suite runs quickly
    # production uses the default secure settings recommended by RFC 9106
    from argon2 import PasswordHasher
    from app import security
    original = (security._hasher, security.DUMMY_HASH)
    security._hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
    security.DUMMY_HASH = security._hasher.hash("dummy-password-for-timing-only")
    yield
    security._hasher, security.DUMMY_HASH = original


@pytest.fixture
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "INSTANCE_DIR": str(tmp_path),
        "SECRET_KEY": "test-secret",
        "FIELD_KEYS": Fernet.generate_key().decode(),
        "AUDIT_HMAC_KEY": "test-audit-key",
        "WTF_CSRF_ENABLED": False,       # enabled explicitly in the CSRF test
        "RATELIMIT_ENABLED": False,      # enabled explicitly in the rate-limit test
        "USE_MOCK_MONGO": True,     

        "STUDENT_EMAIL_DOMAINS": ("uni.test", "e2e.example.com","leedstrinity.ac.uk",),
        "APP_BASE_URL": "http://localhost:5000",
        "MAIL_SERVER": None,     
    })
    yield app


@pytest.fixture
def client(app):
    return app.test_client()


def make_user(app, role="student", email=None, name=None, student_id=None, password=PASSWORD,
              active=1):
    # add a user directly to the database and return their id
    email = email or f"{role}{abs(hash((role, student_id, name))) % 10000}@uni.test"
    with app.app_context():
        db = get_db("users")
        cur = db.execute(
            "INSERT INTO users (student_id, full_name, email, course, role, password_hash, "
            "is_active, created_at) VALUES (?,?,?,?,?,?,?,?)",
            (student_id, name or f"Test {role.title()}", email, "BSc Computing", role,
             hash_password(password), active, now_iso()),
        )
        db.commit()
        return cur.lastrowid


def login(client, email, password=PASSWORD, follow=False):
    return client.post("/login", data={"email": email, "password": password},
                       follow_redirects=follow)


@pytest.fixture
def users(app):
    # create two student accounts, two staff accounts and one admin account
    return {
       "alice": make_user(app, "student", "alice@uni.test", "Alice Archer", "S1000001"),
               "bob": make_user(app, "student", "bob@uni.test", "Bob Baker", "S1000002"),
               "sam": make_user(app, "staff", "sam@uni.test", "Sam Support"),
               "tina": make_user(app, "staff", "tina@uni.test", "Tina Team"),
               "ada": make_user(app, "admin", "ada@uni.test", "Ada Admin"),
    }


@pytest.fixture
def as_user(app):
    # log in a test client using the given email and return it
    def _as(email):
        c = app.test_client()
        r = login(c, email)
        assert r.status_code == 302, "login failed in fixture"
        return c
    return _as
