# Secure Login System

A complete, security-focused user authentication web application built with **Python**, **Flask**, **SQLite**, **Flask-Bcrypt**, and **Flask-WTF**. Designed for cybersecurity internship evaluation and portfolio presentation, this project demonstrates secure credential storage, CSRF protection, SQL injection prevention, and hardened session management.

---

## Project Overview

Authentication is one of the most critical attack surfaces in modern web applications. Weak password storage, missing CSRF tokens, SQL injection vulnerabilities, and insecure session cookies routinely lead to account compromise. This **Secure Login System** implements industry-standard defensive controls in a clean, modular Flask architecture with a responsive cybersecurity-themed user interface.

---

## Objectives

- Build a complete end-to-end authentication flow: **Registration**, **Login**, **Protected Dashboard**, and **POST-based Logout**.
- Eliminate common OWASP Top 10 authentication pitfalls (plaintext passwords, SQL injection, CSRF, user enumeration, and session fixation).
- Keep configuration secrets outside source control using environment variables.
- Verify all security controls using an automated `pytest` test suite against an isolated temporary SQLite database.

---

## Features

- **User Registration (`/register`)**
  - Server-side validation for usernames (3–30 alphanumeric, `_`, `-` characters) and passwords (minimum 8 characters, maximum 72 UTF-8 bytes for bcrypt compatibility).
  - Duplicate username prevention.
  - Password confirmation check.
  - Salted bcrypt password hashing via `Flask-Bcrypt`.
- **User Login (`/login`)**
  - Bcrypt hash verification without ever storing or logging plaintext passwords.
  - Generic error messages (`"Invalid username or password."`) to prevent username enumeration.
  - Session clearing (`session.clear()`) prior to authentication to mitigate session fixation.
- **Secure Dashboard (`/dashboard`)**
  - Protected by a `@login_required` decorator.
  - Displays a personalized welcome message and account creation timestamp.
  - Redirects unauthenticated visitors to `/login`.
- **Secure Logout (`/logout`)**
  - Accepts **POST** requests only (protected by CSRF token).
  - Clears the entire user session and redirects to `/login`.
- **Modern Cybersecurity UI**
  - Dark navy and blue gradient background with crisp white cards, responsive layout, clean typography, and accessible form feedback.

---

## Technologies Used

- **Backend:** Python 3, Flask
- **Database:** SQLite (`sqlite3` with parameterized queries)
- **Password Hashing:** Flask-Bcrypt (`bcrypt`)
- **CSRF Protection:** Flask-WTF (`CSRFProtect`)
- **Environment Management:** `python-dotenv`
- **Frontend:** HTML5, CSS3, Jinja2 templates
- **Testing:** `pytest` + Flask test client

---

## Project Folder Structure

```text
Secure-Login-System/
├── app.py                  # Flask application factory, routes, validation, DB setup
├── requirements.txt        # Python dependencies
├── README.md               # Project documentation
├── .gitignore              # Excludes venv, caches, .env, and database files
├── .env.example            # Template for environment variables
├── templates/
│   ├── login.html          # Sign-in page
│   ├── register.html       # Account registration page
│   └── dashboard.html      # Protected user dashboard
├── static/
│   └── style.css           # Responsive cybersecurity theme stylesheet
└── tests/
    └── test_app.py         # Automated security & functional test suite
```

---

## Installation Instructions (Windows PowerShell)

1. **Clone or open the project directory:**
   ```powershell
   git clone <your-repository-url>
   cd Secure-Login-System
   ```

2. **Create and activate a Python virtual environment:**
   ```powershell
   python -m venv venv
   .\venv\Scripts\Activate.ps1
   ```
   *(If PowerShell blocks script execution, run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` once.)*

3. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

4. **Configure environment variables (Secret Key):**
   Copy `.env.example` to `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
   Generate a cryptographically secure 256-bit secret key:
   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
   Open `.env` and replace `SECRET_KEY=...` with the generated hex string:
   ```env
   SECRET_KEY=<your-generated-64-char-hex-key>
   FLASK_ENV=development
   SESSION_COOKIE_SECURE=false
   ```
   > **Security Note:** Never commit `.env` to GitHub. In production over HTTPS, set `FLASK_ENV=production` and `SESSION_COOKIE_SECURE=true`.

---

## How to Run the Application

With your virtual environment activated and `.env` configured:

```powershell
python app.py
```

The application starts on `http://127.0.0.1:5000` with `debug=False` by default. The SQLite database (`users.db`) and `users` table are created automatically on startup.

---

## How to Register and Log In

1. Open `http://127.0.0.1:5000` in your browser (automatically redirects to `/login`).
2. Click **Create an account** to visit `/register`.
3. Enter a valid username (3–30 characters: letters, numbers, `_`, or `-`) and a password of at least 8 characters, then confirm your password and click **Register Account**.
4. You will be redirected to `/login` with a confirmation message.
5. Sign in with your new credentials to access `/dashboard`.
6. Click **Log Out** on the dashboard to submit a CSRF-protected `POST /logout` request and terminate your session.

---

## Security Implementations

| Control | Implementation Details |
| :--- | :--- |
| **Password Hashing** | `Flask-Bcrypt` hashes passwords with per-user random salts before storing them in SQLite. Plaintext passwords are never saved. |
| **CSRF Protection** | `Flask-WTF` `CSRFProtect` validates hidden `csrf_token` inputs on every `POST` route (`/register`, `/login`, `/logout`). |
| **SQL Injection Prevention** | Every SQLite statement uses parameterized `?` placeholders rather than string formatting or concatenation. |
| **Session Cookie Hardening** | `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = "Lax"`, and `SESSION_COOKIE_SECURE` configurable for HTTPS deployments. |
| **Session Fixation Defense** | `session.clear()` is executed immediately before populating a newly authenticated session. |
| **User Enumeration Mitigation** | Failed logins return a generic `"Invalid username or password."` error regardless of whether the username exists. |
| **Server-Side Input Validation** | Usernames, password lengths, byte limits, and confirmation matches are strictly validated on the server. |
| **Secret Management** | `SECRET_KEY` is loaded from environment variables via `python-dotenv`; debug mode is disabled (`DEBUG=False`). |
| **HTTP Security Headers** | Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Cache-Control: no-store`. |

---

## Testing Instructions

Run the automated test suite using `pytest` (with your virtual environment activated):

```powershell
pytest -v
```

The test suite (`tests/test_app.py`) uses Flask's test client and an isolated temporary SQLite database (cleaned up automatically after tests finish) to verify:

- Successful user registration and bcrypt hash storage
- Duplicate username rejection and server-side validation rules
- Successful login with valid credentials and generic failure on invalid credentials
- Dashboard authentication enforcement and redirect behavior
- POST-only logout and session clearing
- CSRF token enforcement across all POST forms
- Resistance to SQL injection payloads on login and registration
- Session fixation clearing and secure cookie attributes

---

## Screenshots

> Add screenshots of your running application to a `docs/` folder (or similar) before submitting if desired:

- **Login Page:** `![Login Page](docs/screenshots/login.png)` *(Placeholder)*
- **Registration Page:** `![Register Page](docs/screenshots/register.png)` *(Placeholder)*
- **Protected Dashboard:** `![Dashboard](docs/screenshots/dashboard.png)` *(Placeholder)*

---

## Future Enhancements

- Rate limiting and account lockout (e.g., `Flask-Limiter`) to mitigate brute-force login attempts.
- Multi-Factor Authentication (TOTP via authenticator apps).
- Password strength meter and compromised-password checks.
- Email verification and secure time-limited password reset tokens.
- Audit logging for authentication events (successful logins, failed attempts, logouts).

---

## Conclusion

This project delivers a practical, well-tested foundation for secure web authentication in Python Flask. By combining salted bcrypt hashing, CSRF tokens, parameterized SQLite queries, hardened session cookies, and comprehensive automated tests, it demonstrates core defensive engineering practices suitable for both cybersecurity coursework and production-oriented starter templates.
