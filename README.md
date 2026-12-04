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
