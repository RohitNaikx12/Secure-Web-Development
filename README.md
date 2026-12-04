# GymBook – Secure Gym Class Booking System

GymBook is a web application for booking gym classes, built for the Secure Web Development module (MSc Cybersecurity, National College of Ireland). Members book places on classes, trainers manage their own timetable, and administrators manage users and review security events. Security is treated as a requirement in every phase: requirements, design, implementation and testing.

> **Report:** add your report link · **Video:** add your unlisted YouTube link

---

## Features

| Role | Capabilities |
|------|--------------|
| **Visitor** (not logged in) | View the timetable, register as a member |
| **Member** | Book and cancel class places, view own bookings, edit profile, change password, delete own account |
| **Trainer** | Create, edit and delete **their own** classes, view attendee lists for their classes |
| **Admin** | Manage all classes, create users, change roles, activate/deactivate, unlock and delete users, view the audit log |

**CRUD coverage**

| Entity | Create | Read | Update | Delete |
|--------|--------|------|--------|--------|
| Classes | Trainer/Admin | Everyone | Owner trainer/Admin | Owner trainer/Admin |
| Bookings | Member | Member (own), Trainer/Admin (attendees) | Member cancels / re-books | Cascade on class or user deletion |
| Users | Self-registration, Admin | Self (profile), Admin | Self (name, password), Admin (role, status) | Self, Admin |

## Architecture

```
Browser (HTML/CSS, no JavaScript)
   │  HTTPS (in production via reverse proxy)
   ▼
Flask application (view layer: Jinja2 templates)
   ├─ security.py  – CSRF, sessions, RBAC, rate limiting, headers, audit
   ├─ validators.py – server-side allow-list input validation
   ├─ auth / classes / bookings / admin blueprints (controller layer)
   ▼
db.py data-access layer (parameterised SQL only)
   ▼
SQLite database (schema.sql with CHECK, UNIQUE and FOREIGN KEY constraints)
```

```
gymbook/
├── app/
│   ├── __init__.py       # app factory, config, error handlers
│   ├── security.py       # cross-cutting security controls
│   ├── validators.py     # input validation and password policy
│   ├── db.py             # DB access + CLI commands
│   ├── schema.sql        # tables and integrity constraints
│   ├── auth.py           # register, login, logout, profile
│   ├── classes.py        # class CRUD
│   ├── bookings.py       # book / cancel
│   ├── admin.py          # user management, audit log
│   ├── templates/        # Jinja2 views (auto-escaped)
│   └── static/style.css
├── tests/                # pytest functional + security tests
├── docs/threat-model.md  # DFD, STRIDE, misuse cases
├── .github/workflows/ci.yml  # CI: tests, Bandit, pip-audit
├── run.py / wsgi.py
└── requirements*.txt
```

## Technology choices

- **Python 3.12+ / Flask 3.1** – a small micro-framework with a minimal dependency footprint. Every security control is visible in the code rather than hidden inside framework magic. The trade-off is that controls such as CSRF and rate limiting had to be written by hand and tested (see `tests/`), where Django would provide them built in.
- **SQLite** – zero-configuration storage suitable for a single-instance deployment. Integrity rules are enforced in the schema as well as in code. For production scale, PostgreSQL would be the swap-in. The data-access layer is isolated in `db.py` to make that switch easier.
- **Jinja2** – context-aware auto-escaping protects against XSS by default.
- **Werkzeug `scrypt`** – memory-hard password hashing with a per-password salt.
- **No client-side JavaScript** – removes a whole class of DOM-XSS risk and allows a strict Content-Security-Policy (`script-src 'self'`, with no inline code).

## Security controls (mapped to OWASP Top 10:2021)

| OWASP category | Controls in GymBook |
|----------------|--------------------|
| **A01 Broken Access Control** | `roles_required` decorator (RBAC). Object-level ownership checks: trainers can only change their own classes, and members can only cancel their own bookings (IDOR prevention). State changes are POST-only. Admins cannot demote, deactivate or delete themselves. Denied attempts are audited. |
| **A02 Cryptographic Failures** | scrypt password hashing. Secret key comes from the environment. HSTS and `Secure`/`__Host-` cookies when deployed over HTTPS. No secrets in the repository (`.env` is in `.gitignore`). |
| **A03 Injection** | 100% parameterised SQL. LIKE wildcards in search input are escaped. Jinja2 auto-escaping. Allow-list validation of every field. Schema CHECK constraints. |
| **A04 Insecure Design** | Threat model (STRIDE + misuse cases). Business rules enforced server-side: capacity, no double booking, no booking or cancelling past classes, capacity can't drop below current bookings. An atomic `BEGIN IMMEDIATE` transaction prevents overbooking race conditions. |
| **A05 Security Misconfiguration** | Strict CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP. Debug mode is never enabled. Generic error pages (no stack traces). 64 KB request size limit. The app refuses to start in production without `SECRET_KEY`. |
| **A06 Vulnerable Components** | One runtime dependency. Versions pinned. `pip-audit` runs in CI. |
| **A07 Identification & Authentication Failures** | NIST SP 800-63B password policy (12+ characters, common-password blocklist, must not contain the email name). Account lockout after 5 failures (15 min). IP rate limiting on login, registration and password change. Generic login errors and constant-time dummy hashing prevent user enumeration. Session ID regenerated on login (fixation). 30-min idle and 2-h absolute timeouts. Server-side session revocation via `session_version` on password, role or status change. |
| **A08 Software & Data Integrity** | CSRF synchroniser tokens on every state-changing request (compared with `hmac.compare_digest`). Role field ignored on registration (mass-assignment protection). CI pipeline on every push. |
| **A09 Logging & Monitoring Failures** | `audit_log` table and app logs record logins, failures, lockouts, access denials, CSRF failures, rate limiting and all admin/CRUD actions with IP. Passwords are never logged. Admin audit view highlights suspicious events. |
| **A10 SSRF** | The application makes no outbound requests from user input. |

## Getting started

Requirements: Python 3.10 or newer.

```bash
git clone <your-repo-url> gymbook && cd gymbook
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt

# Generate a secret key and export it (Windows PowerShell: $env:SECRET_KEY="...")
export SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")

flask --app run init-db
flask --app run seed-demo          # demo users + sample classes; prints passwords
python run.py                      # http://127.0.0.1:5000
```

`seed-demo` generates a random password per account and prints it once. For a recorded demo you can set one known password: `DEMO_PASSWORD="Demo-Passphrase-2026" flask --app run seed-demo`.

Demo accounts: `admin@gymbook.local`, `trainer@gymbook.local`, `trainer2@gymbook.local`, `member@gymbook.local`, `member2@gymbook.local`.

To create a real administrator interactively: `flask --app run create-admin`.

### Production deployment

```bash
export APP_ENV=production SECRET_KEY=<64 hex chars> TRUSTED_PROXY_COUNT=1
gunicorn -w 1 -b 127.0.0.1:8000 wsgi:app
```

Put it behind nginx (or similar) terminating TLS. In production the session cookie becomes `__Host-gymbook` with `Secure`, and HSTS is sent. A single worker is used because the rate limiter is in-memory; to scale out, move rate-limit state to Redis.

## Testing

```bash
pytest -q                 # 46 functional and security tests
bandit -r app -ll         # SAST
pip-audit -r requirements.txt   # dependency (SCA) scan
```

The test suite (`tests/`) covers:

- **Authentication** – hashing, password policy, lockout, enumeration resistance, session fixation, idle timeout, revocation of other sessions, open-redirect protection
- **Access control** – role restrictions for every protected route, object-level ownership (IDOR), mass assignment, immediate effect of role changes
- **Injection and XSS** – SQL injection login bypass, UNION injection in search, LIKE wildcard escaping, stored and reflected XSS
- **Platform** – CSRF missing/forged tokens, security headers, cache control, 405 on GET deletes, 413 oversized bodies, rate limiting, audit logging
- **Business rules** – capacity, double booking, past classes, capacity reduction

Dynamic testing (DAST) is recommended with OWASP ZAP baseline/active scans against the running app (`python run.py`). Manual checks can be done with Burp Suite (tampering IDs, replaying requests without CSRF tokens).

GitHub Actions (`.github/workflows/ci.yml`) runs pytest, Bandit and pip-audit on every push and pull request.

## Known limitations and future work

- Rate-limit state is per process (use Redis for multi-worker deployments).
- No email verification or password reset by email (would need an SMTP integration with signed, expiring tokens).
- No multi-factor authentication. TOTP for admin and trainer accounts is the next priority.
- SQLite suits a single instance; PostgreSQL is recommended for concurrent production load.

## References

See the project report for IEEE-style references (OWASP Top 10:2021, OWASP ASVS 4.0.3, NIST SP 800-63B, Flask security documentation).
