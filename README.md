##Gym Class booking System - Secure-Web-Development Project

GymBook is a web application for booking gym classes, Members book places on classes, trainers manage their own timetable, and administrators manage users and review security events. Security is treated as a requirement in every phase: requirements, design, implementation and testing.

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

## Technology choices

- **Python 3.12+ / Flask 3.1** – a small micro-framework with a minimal dependency footprint. Every security control is visible in the code rather than hidden inside framework magic. The trade-off is that controls such as CSRF and rate limiting had to be written by hand and tested (see `tests/`), where Django would provide them built in.
- **SQLite** – zero-configuration storage suitable for a single-instance deployment. Integrity rules are enforced in the schema as well as in code. For production scale, PostgreSQL would be the swap-in. The data-access layer is isolated in `db.py` to make that switch easier.
- **Jinja2** – context-aware auto-escaping protects against XSS by default.
- **Werkzeug `scrypt`** – memory-hard password hashing with a per-password salt.
- **No client-side JavaScript** – removes a whole class of DOM-XSS risk and allows a strict Content-Security-Policy (`script-src 'self'`, with no inline code).
