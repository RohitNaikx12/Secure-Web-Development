"""Admin functions: user management (CRUD) and audit log review."""
from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   request, url_for)

from .db import create_user, execute, query_all, query_one
from .security import audit, roles_required
from .validators import (validate_email, validate_name, validate_password,
                         validate_role)

bp = Blueprint("admin", __name__, url_prefix="/admin")


def get_user_or_404(user_id):
    u = query_one("SELECT * FROM users WHERE id = ?", (user_id,))
    if u is None:
        abort(404)
    return u


def forbid_self(user_id, action):
    if user_id == g.user["id"]:
        flash(f"You cannot {action} your own account.", "error")
        return True
    return False


@bp.route("/users")
@roles_required("admin")
def users():
    q = (request.args.get("q") or "").strip()[:50]
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        rows = query_all("SELECT * FROM users WHERE email LIKE ? ESCAPE '\\' OR full_name LIKE ?"
                         " ESCAPE '\\' ORDER BY created_at DESC LIMIT 200", (like, like))
    else:
        rows = query_all("SELECT * FROM users ORDER BY created_at DESC LIMIT 200")
    return render_template("admin/users.html", users=rows, q=q)


@bp.route("/users/new", methods=("GET", "POST"))
@roles_required("admin")
def new_user():
    form = {}
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        name = (request.form.get("full_name") or "").strip()
        role = request.form.get("role") or ""
        password = request.form.get("password") or ""
        form = {"email": email, "full_name": name, "role": role}
        errors = (validate_email(email) + validate_name(name) + validate_role(role)
                  + validate_password(password, email))
        if not errors and query_one("SELECT 1 FROM users WHERE email = ?", (email,)):
            errors.append("A user with that email already exists.")
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            uid = create_user(email, name, password, role)
            audit("admin_user_created", f"target={uid} role={role}")
            flash(f"User {email} created as {role}.", "success")
            return redirect(url_for("admin.users"))
    return render_template("admin/user_form.html", form=form)


@bp.route("/users/<int:user_id>/role", methods=("POST",))
@roles_required("admin")
def change_role(user_id):
    u = get_user_or_404(user_id)
    role = request.form.get("role") or ""
    if forbid_self(user_id, "change the role of"):
        return redirect(url_for("admin.users"))
    if validate_role(role):
        abort(400)
    if u["role"] == "trainer" and role != "trainer" and query_one(
            "SELECT 1 FROM gym_classes WHERE trainer_id = ?", (user_id,)):
        flash("This trainer still owns classes. Delete or reassign them first.", "error")
        return redirect(url_for("admin.users"))
    # Role change revokes existing sessions so new privileges apply immediately.
    execute("UPDATE users SET role = ?, session_version = session_version + 1 WHERE id = ?",
            (role, user_id))
    audit("admin_role_changed", f"target={user_id} {u['role']}->{role}")
    flash(f"{u['email']} is now a {role}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/toggle-active", methods=("POST",))
@roles_required("admin")
def toggle_active(user_id):
    u = get_user_or_404(user_id)
    if forbid_self(user_id, "deactivate"):
        return redirect(url_for("admin.users"))
    new_state = 0 if u["is_active"] else 1
    execute("UPDATE users SET is_active = ?, session_version = session_version + 1 WHERE id = ?",
            (new_state, user_id))
    audit("admin_user_activated" if new_state else "admin_user_deactivated", f"target={user_id}")
    flash(f"{u['email']} {'activated' if new_state else 'deactivated'}.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/unlock", methods=("POST",))
@roles_required("admin")
def unlock(user_id):
    u = get_user_or_404(user_id)
    execute("UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = ?", (user_id,))
    audit("admin_user_unlocked", f"target={user_id}")
    flash(f"{u['email']} unlocked.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/delete", methods=("POST",))
@roles_required("admin")
def delete_user(user_id):
    u = get_user_or_404(user_id)
    if forbid_self(user_id, "delete"):
        return redirect(url_for("admin.users"))
    if query_one("SELECT 1 FROM gym_classes WHERE trainer_id = ?", (user_id,)):
        flash("This trainer still owns classes. Delete or reassign them first.", "error")
        return redirect(url_for("admin.users"))
    execute("DELETE FROM users WHERE id = ?", (user_id,))
    audit("admin_user_deleted", f"target={user_id} email={u['email']}")
    flash(f"{u['email']} deleted.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@roles_required("admin")
def audit_log():
    rows = query_all(
        "SELECT a.*, u.email FROM audit_log a LEFT JOIN users u ON u.id = a.user_id"
        " ORDER BY a.id DESC LIMIT 300")
    return render_template("admin/audit.html", rows=rows)
