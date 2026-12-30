"""
Automated security and functional tests for the Secure Login System.

Uses Flask's built-in test client and an isolated temporary SQLite database
per test so development data is never touched.
"""

import os
import re
import secrets
import sqlite3
import sys

import pytest

# Ensure project root is importable whether running `pytest` or `python -m pytest`.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# Configure a cryptographically random test SECRET_KEY before importing the app.
os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))

from app import bcrypt, create_app


def extract_csrf_token(html_bytes):
    """Extract the hidden CSRF token from a rendered HTML form."""
    html = html_bytes.decode("utf-8")
    match = re.search(
        r'name="csrf_token"[^>]*value="([^"]+)"',
        html,
    )
    assert match is not None, "Expected csrf_token hidden input in HTML response."
    return match.group(1)


@pytest.fixture
def app_and_db(tmp_path):
    """Create a fresh Flask app instance backed by a temporary SQLite DB."""
    db_path = tmp_path / "test_users.db"
    test_secret_key = secrets.token_hex(32)
    os.environ["SECRET_KEY"] = test_secret_key
    app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": test_secret_key,
            "DATABASE": str(db_path),
            "WTF_CSRF_ENABLED": True,
            "SESSION_COOKIE_SECURE": False,
        }
    )
    yield app, db_path


@pytest.fixture
def client(app_and_db):
    """Provide a Flask test client with CSRF enabled."""
    app, _ = app_and_db
    return app.test_client()


def register_user(client, username, password, confirm_password=None):
    """Helper to fetch a valid CSRF token and submit the registration form."""
    if confirm_password is None:
        confirm_password = password
    get_resp = client.get("/register")
    token = extract_csrf_token(get_resp.data)
    return client.post(
        "/register",
        data={
            "csrf_token": token,
            "username": username,
            "password": password,
            "confirm_password": confirm_password,
        },
        follow_redirects=False,
    )


def login_user(client, username, password):
    """Helper to fetch a valid CSRF token and submit the login form."""
    get_resp = client.get("/login")
    token = extract_csrf_token(get_resp.data)
    return client.post(
        "/login",
        data={
            "csrf_token": token,
            "username": username,
            "password": password,
        },
        follow_redirects=False,
    )


def test_user_registration_works_and_stores_bcrypt_hash(app_and_db, client):
    """Registering a valid user creates the record with a bcrypt password hash."""
    _, db_path = app_and_db
    raw_password = "StrongPassword123!"

    response = register_user(client, "alice_sec", raw_password)
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    row = conn.execute(
        "SELECT username, password_hash FROM users WHERE username = ?",
        ("alice_sec",),
    ).fetchone()
    conn.close()

    assert row is not None
    assert row["username"] == "alice_sec"
    assert row["password_hash"] != raw_password
    assert row["password_hash"].startswith(("$2a$", "$2b$", "$2y$"))
    assert bcrypt.check_password_hash(row["password_hash"], raw_password)


def test_duplicate_username_rejected(client):
    """Registering the same username twice must fail with HTTP 409."""
    first = register_user(client, "bob_analyst", "SecurePass99!")
    assert first.status_code == 302

    second = register_user(client, "bob_analyst", "AnotherPass99!")
    assert second.status_code == 409
    assert b"already taken" in second.data


def test_registration_validation_enforces_password_length_and_match(client):
    """Short passwords and mismatched confirmations are rejected server-side."""
    short_resp = register_user(client, "charlie_01", "short")
    assert short_resp.status_code == 400
    assert b"at least 8 characters" in short_resp.data

    mismatch_resp = register_user(
        client, "charlie_01", "ValidPass123", "DifferentPass123"
    )
    assert mismatch_resp.status_code == 400
    assert b"Passwords do not match" in mismatch_resp.data


def test_valid_login_succeeds_and_displays_dashboard(client):
    """A registered user can log in and view the personalized dashboard."""
    register_user(client, "dana_cyber", "MyStrongPass#2026")

    login_resp = login_user(client, "dana_cyber", "MyStrongPass#2026")
    assert login_resp.status_code == 302
    assert "/dashboard" in login_resp.headers["Location"]

    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 200
    assert b"Welcome, dana_cyber" in dash_resp.data


def test_invalid_login_fails_with_generic_error(client):
    """Wrong password and unknown user both return identical generic error."""
    register_user(client, "eve_tester", "CorrectHorse99!")

    wrong_pw = login_user(client, "eve_tester", "WrongPassword99!")
    unknown_user = login_user(client, "nonexistent_user", "AnyPassword99!")

    assert wrong_pw.status_code == 401
    assert unknown_user.status_code == 401
    assert b"Invalid username or password." in wrong_pw.data
    assert b"Invalid username or password." in unknown_user.data


def test_dashboard_requires_authentication(client):
    """Unauthenticated visitors to /dashboard are redirected to /login."""
    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_logout_requires_post_and_clears_session(client):
    """POST /logout clears the session and blocks subsequent dashboard access."""
    register_user(client, "frank_ops", "OperationSafe88!")
    login_user(client, "frank_ops", "OperationSafe88!")

    # GET /logout must not be allowed.
    get_logout = client.get("/logout")
    assert get_logout.status_code == 405

    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 200
    token = extract_csrf_token(dash_resp.data)

    post_logout = client.post(
        "/logout",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert post_logout.status_code == 302
    assert "/login" in post_logout.headers["Location"]

    with client.session_transaction() as sess:
        assert "user_id" not in sess
        assert "username" not in sess

    after_logout = client.get("/dashboard", follow_redirects=False)
    assert after_logout.status_code == 302
    assert "/login" in after_logout.headers["Location"]


def test_csrf_protection_rejects_requests_without_valid_tokens(client):
    """POST requests missing or using invalid CSRF tokens are rejected (400)."""
    reg_no_csrf = client.post(
        "/register",
        data={
            "username": "no_csrf_user",
            "password": "ValidPassword123",
            "confirm_password": "ValidPassword123",
        },
    )
    assert reg_no_csrf.status_code == 400

    login_no_csrf = client.post(
        "/login",
        data={"username": "no_csrf_user", "password": "ValidPassword123"},
    )
    assert login_no_csrf.status_code == 400

    logout_no_csrf = client.post("/logout", data={"csrf_token": "invalid-token"})
    assert logout_no_csrf.status_code == 400


def test_sql_injection_cannot_bypass_authentication(client):
    """Classic SQL injection payloads do not bypass login authentication."""
    register_user(client, "admin_user", "SuperSecretPass99!")

    sqli_payloads = [
        "' OR '1'='1",
        "admin_user' --",
        "' OR 1=1 --",
        "\" OR \"\"=\"",
    ]
    for payload in sqli_payloads:
        resp = login_user(client, payload, "irrelevant_password")
        assert resp.status_code == 401
        assert b"Invalid username or password." in resp.data

        dash = client.get("/dashboard", follow_redirects=False)
        assert dash.status_code == 302
        assert "/login" in dash.headers["Location"]


def test_session_fixation_prevented_and_cookie_flags_configured(app_and_db, client):
    """Pre-login session values are cleared on login and cookie flags are secure."""
    app, _ = app_and_db
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"
    assert app.config["DEBUG"] is False

    register_user(client, "grace_sec", "HardenedPass2026!")

    with client.session_transaction() as sess:
        sess["attacker_injected_key"] = "malicious_value"

    login_resp = login_user(client, "grace_sec", "HardenedPass2026!")
    assert login_resp.status_code == 302

    with client.session_transaction() as sess:
        assert "attacker_injected_key" not in sess
        assert sess.get("username") == "grace_sec"
