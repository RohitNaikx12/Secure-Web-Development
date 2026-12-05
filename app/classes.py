"""Gym class management (CRUD). Trainers manage their own classes; admins manage all."""
from datetime import datetime

from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   request, url_for)

from .db import execute, query_all, query_one
from .security import audit, login_required, roles_required
from .validators import parse_int, validate_class_form

bp = Blueprint("classes", __name__, url_prefix="/classes")

CLASS_SELECT = """
    SELECT c.*, u.full_name AS trainer_name,
           (SELECT COUNT(*) FROM bookings b
             WHERE b.class_id = c.id AND b.status = 'booked') AS booked
      FROM gym_classes c JOIN users u ON u.id = c.trainer_id
"""


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


def get_class_or_404(class_id):
    row = query_one(CLASS_SELECT + " WHERE c.id = ?", (class_id,))
    if row is None:
        abort(404)
    return row


def can_manage(gym_class):
    """Object-level authorisation: owner trainer or any admin."""
    return g.user is not None and (
        g.user["role"] == "admin"
        or (g.user["role"] == "trainer" and gym_class["trainer_id"] == g.user["id"])
    )


def require_manage(gym_class):
    if not can_manage(gym_class):
        audit("access_denied", f"manage class id={gym_class['id']}")
        abort(403)


def trainers():
    return query_all("SELECT id, full_name FROM users WHERE role = 'trainer' AND is_active = 1"
                     " ORDER BY full_name")


def resolve_trainer_id(form):
    """Trainers always own what they create; admins may choose a trainer."""
    if g.user["role"] != "admin":
        return g.user["id"], []
    tid, errs = parse_int(form.get("trainer_id"), 1, 10**9, "Trainer")
    if errs:
        return None, errs
    if not query_one("SELECT 1 FROM users WHERE id = ? AND role = 'trainer' AND is_active = 1", (tid,)):
        return None, ["Choose a valid trainer."]
    return tid, []


@bp.route("/")
def list_classes():
    q = (request.args.get("q") or "").strip()[:50]
    params = [now_str()]
    sql = CLASS_SELECT + " WHERE c.start_time > ?"
    if q:
        # LIKE wildcards in user input are escaped so they match literally.
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        sql += " AND (c.title LIKE ? ESCAPE '\\' OR c.location LIKE ? ESCAPE '\\')"
        params += [like, like]
    sql += " ORDER BY c.start_time LIMIT 100"
    classes = query_all(sql, params)

    my_bookings = {}
    if g.user and g.user["role"] == "member":
        rows = query_all("SELECT id, class_id FROM bookings WHERE user_id = ? AND status = 'booked'",
                         (g.user["id"],))
        my_bookings = {r["class_id"]: r["id"] for r in rows}
    return render_template("classes/list.html", classes=classes, q=q, my_bookings=my_bookings)


@bp.route("/<int:class_id>")
def detail(class_id):
    c = get_class_or_404(class_id)
    booking = None
    if g.user and g.user["role"] == "member":
        booking = query_one("SELECT * FROM bookings WHERE user_id = ? AND class_id = ?"
                            " AND status = 'booked'", (g.user["id"], class_id))
    return render_template("classes/detail.html", c=c, booking=booking,
                           can_manage=can_manage(c), is_past=c["start_time"] <= now_str())


@bp.route("/teaching")
@roles_required("trainer", "admin")
def teaching():
    if g.user["role"] == "admin":
        rows = query_all(CLASS_SELECT + " ORDER BY c.start_time DESC LIMIT 200")
    else:
        rows = query_all(CLASS_SELECT + " WHERE c.trainer_id = ? ORDER BY c.start_time DESC",
                         (g.user["id"],))
    return render_template("classes/teaching.html", classes=rows, now=now_str())


@bp.route("/new", methods=("GET", "POST"))
@roles_required("trainer", "admin")
def create():
    form = request.form if request.method == "POST" else {}
    if request.method == "POST":
        data, errors = validate_class_form(request.form)
        trainer_id, terr = resolve_trainer_id(request.form)
        errors += terr
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            cid = execute(
                "INSERT INTO gym_classes (title, description, trainer_id, location, start_time,"
                " duration_min, capacity) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (data["title"], data["description"], trainer_id, data["location"],
                 data["start_time"], data["duration_min"], data["capacity"]))
            audit("class_created", f"id={cid} title={data['title']}")
            flash("Class created.", "success")
            return redirect(url_for("classes.detail", class_id=cid))
    return render_template("classes/form.html", c=None, form=form, trainers=trainers())


@bp.route("/<int:class_id>/edit", methods=("GET", "POST"))
@roles_required("trainer", "admin")
def edit(class_id):
    c = get_class_or_404(class_id)
    require_manage(c)
    form = request.form if request.method == "POST" else {
        "title": c["title"], "description": c["description"], "location": c["location"],
        "start_time": c["start_time"].replace(" ", "T"), "duration_min": c["duration_min"],
        "capacity": c["capacity"], "trainer_id": c["trainer_id"]}
    if request.method == "POST":
        data, errors = validate_class_form(request.form)
        trainer_id, terr = resolve_trainer_id(request.form)
        if g.user["role"] != "admin":
            trainer_id = c["trainer_id"]
        errors += terr
        if data.get("capacity") is not None and data["capacity"] < c["booked"]:
            errors.append(f"Capacity cannot be lower than current bookings ({c['booked']}).")
        if errors:
            for e in errors:
                flash(e, "error")
        else:
            execute(
                "UPDATE gym_classes SET title = ?, description = ?, trainer_id = ?, location = ?,"
                " start_time = ?, duration_min = ?, capacity = ?, updated_at = datetime('now')"
                " WHERE id = ?",
                (data["title"], data["description"], trainer_id, data["location"],
                 data["start_time"], data["duration_min"], data["capacity"], class_id))
            audit("class_updated", f"id={class_id}")
            flash("Class updated.", "success")
            return redirect(url_for("classes.detail", class_id=class_id))
    return render_template("classes/form.html", c=c, form=form, trainers=trainers())


@bp.route("/<int:class_id>/delete", methods=("POST",))
@roles_required("trainer", "admin")
def delete(class_id):
    c = get_class_or_404(class_id)
    require_manage(c)
    execute("DELETE FROM gym_classes WHERE id = ?", (class_id,))
    audit("class_deleted", f"id={class_id} title={c['title']} bookings={c['booked']}")
    flash("Class deleted. Any bookings for it were removed.", "success")
    return redirect(url_for("classes.teaching"))


@bp.route("/<int:class_id>/attendees")
@login_required
def attendees(class_id):
    c = get_class_or_404(class_id)
    require_manage(c)
    rows = query_all(
        "SELECT u.full_name, u.email, b.created_at FROM bookings b JOIN users u ON u.id = b.user_id"
        " WHERE b.class_id = ? AND b.status = 'booked' ORDER BY b.created_at", (class_id,))
    return render_template("classes/attendees.html", c=c, attendees=rows)
