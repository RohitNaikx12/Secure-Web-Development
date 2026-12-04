"""Cross-cutting security controls.

- CSRF protection (synchroniser token pattern)
- Session loading with idle timeout and server-side revocation (session_version)
- Role-based access control decorators
- In-memory rate limiting
- HTTP security headers
- Audit logging of security-relevant events
"""
import hmac
import secrets
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import (abort, current_app, flash, g, redirect, request, session,
                   url_for)
from markupsafe import Markup, escape

from .db import execute, query_one

# ------------------------------------------------------------- audit ----

def client_ip():
    return request.remote_addr or "unknown"


def audit(action, detail="", user_id=None):
    """Record a security event. Never pass secrets (passwords, tokens) here."""
    if user_id is None and getattr(g, "user", None) is not None:
        user_id = g.user["id"]
    detail = str(detail)[:500]
    execute(
        "INSERT INTO audit_log (user_id, action, detail, ip) VALUES (?, ?, ?, ?)",
        (user_id, action, detail, client_ip()),
    )
    current_app.logger.info("AUDIT user=%s action=%s ip=%s detail=%s",
                            user_id, action, client_ip(), detail)


# -------------------------------------------------------------- CSRF ----

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def csrf_field():
    return Markup('<input type="hidden" name="csrf_token" value="%s">' % escape(csrf_token()))


def csrf_protect():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        expected = session.get("_csrf")
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not expected or not sent or not hmac.compare_digest(expected, sent):
            audit("csrf_failure", f"path={request.path}")
            abort(400, description="Invalid or missing CSRF token. Reload the page and try again.")


# ----------------------------------------------------------- session ----

def load_logged_in_user():
    g.user = None
    user_id = session.get("user_id")
    if user_id is None:
        return
    now = time.time()
    idle_limit = current_app.config["IDLE_TIMEOUT_SECONDS"]
    if now - session.get("last_seen", 0) > idle_limit:
        session.clear()
        flash("Your session expired due to inactivity. Please log in again.", "info")
        return
    user = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    # session_version lets the server revoke cookie-based sessions
    # (password change, deactivation, role change).
    if user is None or not user["is_active"] or user["session_version"] != session.get("sv"):
        session.clear()
        return
    g.user = user
    session["last_seen"] = now


def start_session(user):
    """Called after successful authentication. Clearing first prevents
    session fixation; a fresh CSRF token is issued."""
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["sv"] = user["session_version"]
    session["last_seen"] = time.time()
    session["_csrf"] = secrets.token_urlsafe(32)


# -------------------------------------------------------------- RBAC ----

def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def roles_required(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("auth.login", next=request.path))
            if g.user["role"] not in roles:
                audit("access_denied", f"path={request.path} role={g.user['role']}")
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# -------------------------------------------------------- rate limit ----

class RateLimiter:
    """Sliding-window limiter kept in process memory.

    Adequate for a single-process deployment; a multi-worker deployment
    should move this state to a shared store such as Redis.
    """

    def __init__(self):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key, limit, window):
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= now - window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


def rate_limit(limit, window_seconds, scope):
    """Limit POST requests to a view per client IP."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if request.method == "POST" and current_app.config.get("RATELIMIT_ENABLED", True):
                limiter = current_app.extensions["rate_limiter"]
                if not limiter.allow(f"{scope}:{client_ip()}", limit, window_seconds):
                    audit("rate_limited", f"scope={scope}")
                    abort(429)
            return view(*args, **kwargs)
        return wrapped
    return decorator


# ----------------------------------------------------------- headers ----

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; "
       "frame-ancestors 'none'")


def set_security_headers(resp):
    h = resp.headers
    h["Content-Security-Policy"] = CSP
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "strict-origin-when-cross-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    h["Cross-Origin-Opener-Policy"] = "same-origin"
    h["Cross-Origin-Resource-Policy"] = "same-origin"
    if current_app.config.get("SESSION_COOKIE_SECURE"):
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if getattr(g, "user", None) is not None:
        # Prevent authenticated pages being cached by browsers/proxies.
        h["Cache-Control"] = "no-store"
    h.pop("Server", None)
    return resp


def init_security(app):
    app.extensions["rate_limiter"] = RateLimiter()
    app.before_request(csrf_protect)
    app.before_request(load_logged_in_user)
    app.after_request(set_security_headers)
    app.jinja_env.globals["csrf_field"] = csrf_field
