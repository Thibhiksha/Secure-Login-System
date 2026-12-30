"""
Secure Login System - Main Flask Application.

A security-focused user authentication system built with Flask, SQLite,
Flask-Bcrypt, and Flask-WTF. Implements password hashing, CSRF protection,
parameterized SQL queries, secure session cookies, and session fixation protection.
"""

from functools import wraps
import os
import re
import secrets
import sqlite3

from dotenv import load_dotenv
from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_bcrypt import Bcrypt
from flask_wtf.csrf import CSRFError, CSRFProtect

# Load environment variables from a .env file if present (never commit .env to Git).
load_dotenv()

# Initialize Flask extensions without binding to an app yet (application factory pattern).
bcrypt = Bcrypt()
csrf = CSRFProtect()

# Validation rules for usernames and passwords.
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,30}$")
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_BYTES = 72  # Bcrypt safely processes up to 72 UTF-8 bytes.


def create_app(test_config=None):
    """Create and configure the Flask application instance."""
    app = Flask(__name__, instance_relative_config=False)

    base_dir = os.path.abspath(os.path.dirname(__file__))
    default_db_path = os.path.join(base_dir, "users.db")

    # Load SECRET_KEY from test_config or environment variables (never hardcode secrets).
    secret_key = (test_config or {}).get("SECRET_KEY") or os.environ.get("SECRET_KEY")
    if not secret_key:
        if os.environ.get("FLASK_ENV", "").lower() == "production":
            raise RuntimeError(
                "SECRET_KEY environment variable must be set in production."
            )
        # Generate a cryptographically random ephemeral key when none is set in local dev.
        secret_key = secrets.token_hex(32)

    # Default secure configuration.
    app.config.from_mapping(
        SECRET_KEY=secret_key,
        DATABASE=os.environ.get("DATABASE_PATH", default_db_path),
        DEBUG=False,
        TESTING=False,
        WTF_CSRF_ENABLED=True,
        # Cookie security settings.
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # Enable SESSION_COOKIE_SECURE=True in .env when serving over HTTPS.
        SESSION_COOKIE_SECURE=(
            os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true"
        ),
        PERMANENT_SESSION_LIFETIME=1800,  # 30 minutes session timeout.
    )

    # Override configuration when test settings are passed (e.g., temporary test DB).
    if test_config is not None:
        app.config.from_mapping(test_config)

    # Bind extensions to the configured app.
    bcrypt.init_app(app)
    csrf.init_app(app)

    # Ensure database schema exists on startup.
    init_db(app)

    # ------------------------------------------------------------------
    # Database Lifecycle Helpers
    # ------------------------------------------------------------------

    def get_db():
        """Return a per-request SQLite database connection."""
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(exception=None):
        """Close the database connection automatically at the end of the request."""
        db = g.pop("db", None)
        if db is not None:
            db.close()

    # ------------------------------------------------------------------
    # Security Headers & Error Handlers
    # ------------------------------------------------------------------

    @app.after_request
    def add_security_headers(response):
        """Attach defensive HTTP security headers to every response."""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        # Prevent browsers from caching sensitive auth/dashboard pages.
        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, max-age=0"
        )
        response.headers["Pragma"] = "no-cache"
        return response

    @app.errorhandler(CSRFError)
    def handle_csrf_error(error):
        """Return HTTP 400 when a POST request lacks a valid CSRF token."""
        flash(
            "Security verification failed (invalid or missing CSRF token). "
            "Please try again.",
            "error",
        )
        return render_template("login.html"), 400

    # ------------------------------------------------------------------
    # Authentication Decorator
    # ------------------------------------------------------------------

    def login_required(view):
        """Protect routes by requiring an authenticated session."""

        @wraps(view)
        def wrapped_view(*args, **kwargs):
            if "user_id" not in session or "username" not in session:
                flash("Please sign in to access the dashboard.", "error")
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped_view

    # ------------------------------------------------------------------
    # Application Routes
    # ------------------------------------------------------------------

    @app.route("/")
    def index():
        """Redirect visitors to the dashboard if signed in, otherwise to login."""
        if "user_id" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        """Handle new user registration with server-side validation and bcrypt."""
        if "user_id" in session:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            # Server-side input validation.
            errors = validate_registration(username, password, confirm_password)
            if errors:
                for message in errors:
                    flash(message, "error")
                return render_template("register.html", username=username), 400

            db = get_db()

            # Parameterized query prevents SQL injection.
            existing_user = db.execute(
                "SELECT id FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            if existing_user is not None:
                flash(
                    "That username is already taken. Please choose another.",
                    "error",
                )
                return render_template("register.html", username=username), 409

            # Hash the password with bcrypt (never store plaintext passwords).
            password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

            try:
                db.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, password_hash),
                )
                db.commit()
            except sqlite3.IntegrityError:
                flash(
                    "That username is already taken. Please choose another.",
                    "error",
                )
                return render_template("register.html", username=username), 409

            flash("Account created successfully! You can now sign in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        """Authenticate users with bcrypt verification and session fixation defense."""
        if "user_id" in session:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")

            if not username or not password:
                flash("Invalid username or password.", "error")
                return render_template("login.html", username=username), 401

            db = get_db()
            # Parameterized SQL query prevents SQL injection bypass attempts.
            user = db.execute(
                "SELECT id, username, password_hash, created_at FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            # Always display a generic error so attackers cannot enumerate usernames.
            if user is None or not bcrypt.check_password_hash(
                user["password_hash"], password
            ):
                flash("Invalid username or password.", "error")
                return render_template("login.html", username=username), 401

            # Prevent session fixation by clearing any prior session before authenticating.
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["created_at"] = user["created_at"]
            session.permanent = True

            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.route("/dashboard")
    @login_required
    def dashboard():
        """Display the protected user dashboard for authenticated sessions only."""
        return render_template(
            "dashboard.html",
            username=session.get("username"),
            created_at=session.get("created_at"),
        )

    @app.route("/logout", methods=["POST"])
    def logout():
        """Securely log out the user via POST and clear the session."""
        session.clear()
        flash("You have been securely logged out.", "success")
        return redirect(url_for("login"))

    return app


def init_db(app):
    """Initialize the SQLite database schema automatically if it does not exist."""
    db_path = app.config["DATABASE"]
    db_dir = os.path.dirname(os.path.abspath(db_path))
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)

    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def validate_registration(username, password, confirm_password):
    """Validate registration fields on the server side and return error messages."""
    errors = []

    if not username:
        errors.append("Username is required.")
    elif not USERNAME_PATTERN.match(username):
        errors.append(
            "Username must be 3 to 30 characters and contain only letters, "
            "numbers, underscores, or hyphens."
        )

    if not password:
        errors.append("Password is required.")
    elif len(password) < MIN_PASSWORD_LENGTH:
        errors.append(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    elif len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        errors.append(
            f"Password must not exceed {MAX_PASSWORD_BYTES} bytes."
        )

    # Validate confirmation field whenever provided (or require matching).
    if confirm_password != password:
        errors.append("Passwords do not match.")

    return errors


# Module-level app instance for running with `python app.py` or a WSGI server.
app = create_app()

if __name__ == "__main__":
    # Debug mode is strictly disabled by default for security.
    host = os.environ.get("FLASK_HOST", "127.0.0.1")
    port = int(os.environ.get("FLASK_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
