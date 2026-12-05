"""Authentication and self-service profile management."""
import time

from flask import (Blueprint, abort, current_app, flash, g, redirect,
                   render_template, request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from .db import create_user, execute, query_one
from .security import audit, login_required, rate_limit, start_session
from .validators import (safe_next_url, validate_email, validate_name,
                         validate_password)

bp = Blueprint("auth", __name__, url_prefix="/auth")

# Used to equalise response time when the email does not exist,
# so attackers cannot enumerate accounts by timing.
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing")
GENERIC_LOGIN_ERROR = "Invalid email or password."


@bp.route("/register", methods=("GET", "POST"))
@rate_limit(limit=5, window_seconds=3600, scope="register")
def register():
    if g.user:
        return redirect(url_for("index"))
    form = {"email": "", "full_name": ""}
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        name = (request.form.get("full_name") or "").strip()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""
        form = {"email": email, "full_name": name}

        errors = validate_email(email) + validate_name(name) + validate_password(password, email)
        if password != confirm:
            errors.append("Passwords do not match.")
        if not errors and query_one("SELECT 1 FROM users WHERE email = ?", (email,)):
            # Generic wording limits account enumeration.
            errors.append("Registration failed. If you already have an account, please log in.")
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            # Role is fixed server-side: any 'role' field submitted is ignored
            # (prevents mass-assignment privilege escalation).
            uid = create_user(email, name, password, role="member")
            audit("register", f"email={email}", user_id=uid)
            flash("Account created. Please log in.", "success")
            return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form)


@bp.route("/login", methods=("GET", "POST"))
@rate_limit(limit=10, window_seconds=300, scope="login")
def login():
    if g.user:
        return redirect(url_for("index"))
    email = ""
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        user = query_one("SELECT * FROM users WHERE email = ?", (email,)) if email else None
        now = time.time()

        if user is None:
            check_password_hash(_DUMMY_HASH, password)
            audit("login_failed", f"unknown email={email[:100]}")
            flash(GENERIC_LOGIN_ERROR, "error")
        elif user["locked_until"] and user["locked_until"] > now:
            check_password_hash(_DUMMY_HASH, password)
            audit("login_blocked_locked", user_id=user["id"])
            flash(GENERIC_LOGIN_ERROR + " Accounts are temporarily locked after repeated failures.", "error")
        elif not check_password_hash(user["password_hash"], password):
            fails = user["failed_logins"] + 1
            locked_until = None
            if fails >= current_app.config["MAX_FAILED_LOGINS"]:
                locked_until = now + current_app.config["LOCKOUT_SECONDS"]
                fails = 0
                audit("account_locked", user_id=user["id"])
            execute("UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
                    (fails, locked_until, user["id"]))
            audit("login_failed", user_id=user["id"])
            flash(GENERIC_LOGIN_ERROR, "error")
        elif not user["is_active"]:
            audit("login_blocked_inactive", user_id=user["id"])
            flash(GENERIC_LOGIN_ERROR, "error")
        else:
            execute("UPDATE users SET failed_logins = 0, locked_until = NULL,"
                    " last_login_at = datetime('now') WHERE id = ?", (user["id"],))
            start_session(user)
            audit("login_success", user_id=user["id"])
            target = safe_next_url(request.args.get("next")) or url_for("index")
            return redirect(target)
    return render_template("auth/login.html", email=email)


@bp.route("/logout", methods=("POST",))
def logout():
    if g.user:
        audit("logout")
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/profile", methods=("GET", "POST"))
@login_required
def profile():
    if request.method == "POST":
        name = (request.form.get("full_name") or "").strip()
        errors = validate_name(name)
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            execute("UPDATE users SET full_name = ? WHERE id = ?", (name, g.user["id"]))
            audit("profile_updated")
            flash("Profile updated.", "success")
            return redirect(url_for("auth.profile"))
    return render_template("auth/profile.html")


@bp.route("/profile/password", methods=("POST",))
@login_required
@rate_limit(limit=10, window_seconds=900, scope="password_change")
def change_password():
    current = request.form.get("current_password") or ""
    new = request.form.get("new_password") or ""
    confirm = request.form.get("confirm_password") or ""
    errors = []
    if not check_password_hash(g.user["password_hash"], current):
        errors.append("Current password is incorrect.")
        audit("password_change_failed")
    errors += validate_password(new, g.user["email"])
    if new != confirm:
        errors.append("New passwords do not match.")
    if current and new == current:
        errors.append("New password must differ from the current one.")
    if errors:
        for e in errors:
            flash(e, "error")
        return redirect(url_for("auth.profile"))

    # Bumping session_version invalidates every other session for this user.
    execute("UPDATE users SET password_hash = ?, session_version = session_version + 1"
            " WHERE id = ?", (generate_password_hash(new), g.user["id"]))
    audit("password_changed")
    start_session(query_one("SELECT * FROM users WHERE id = ?", (g.user["id"],)))
    flash("Password changed. Other sessions have been signed out.", "success")
    return redirect(url_for("auth.profile"))


@bp.route("/profile/delete", methods=("POST",))
@login_required
def delete_account():
    if g.user["role"] == "admin":
        flash("Administrators cannot delete their own account.", "error")
        return redirect(url_for("auth.profile"))
    if not check_password_hash(g.user["password_hash"], request.form.get("password") or ""):
        flash("Password is incorrect.", "error")
        return redirect(url_for("auth.profile"))
    if g.user["role"] == "trainer" and query_one(
            "SELECT 1 FROM gym_classes WHERE trainer_id = ?", (g.user["id"],)):
        flash("Please ask an admin to reassign or delete your classes first.", "error")
        return redirect(url_for("auth.profile"))
    uid = g.user["id"]
    execute("DELETE FROM users WHERE id = ?", (uid,))
    audit("account_self_deleted", user_id=uid)
    session.clear()
    flash("Your account and bookings have been deleted.", "info")
    return redirect(url_for("auth.login"))
