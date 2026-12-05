"""Members book and cancel class places."""
import sqlite3

from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   request, url_for)

from .classes import now_str
from .db import execute, get_db, query_all, query_one
from .security import audit, login_required, roles_required

bp = Blueprint("bookings", __name__, url_prefix="/bookings")


@bp.route("/")
@roles_required("member")
def mine():
    rows = query_all(
        "SELECT b.id, b.status, c.id AS class_id, c.title, c.start_time, c.location,"
        "       u.full_name AS trainer_name"
        "  FROM bookings b JOIN gym_classes c ON c.id = b.class_id"
        "  JOIN users u ON u.id = c.trainer_id"
        " WHERE b.user_id = ? AND b.status = 'booked' ORDER BY c.start_time",
        (g.user["id"],))
    return render_template("bookings/mine.html", bookings=rows, now=now_str())


@bp.route("/class/<int:class_id>", methods=("POST",))
@roles_required("member")
def book(class_id):
    conn = get_db()
    try:
        # BEGIN IMMEDIATE takes the write lock up front so the capacity check
        # and insert are atomic (prevents overbooking race conditions).
        conn.execute("BEGIN IMMEDIATE")
        c = conn.execute("SELECT * FROM gym_classes WHERE id = ?", (class_id,)).fetchone()
        if c is None:
            conn.execute("ROLLBACK")
            abort(404)
        if c["start_time"] <= now_str():
            conn.execute("ROLLBACK")
            flash("This class has already started.", "error")
            return redirect(url_for("classes.detail", class_id=class_id))
        booked = conn.execute("SELECT COUNT(*) FROM bookings WHERE class_id = ? AND status = 'booked'",
                              (class_id,)).fetchone()[0]
        existing = conn.execute("SELECT * FROM bookings WHERE user_id = ? AND class_id = ?",
                                (g.user["id"], class_id)).fetchone()
        if existing and existing["status"] == "booked":
            conn.execute("ROLLBACK")
            flash("You have already booked this class.", "info")
            return redirect(url_for("classes.detail", class_id=class_id))
        if booked >= c["capacity"]:
            conn.execute("ROLLBACK")
            flash("Sorry, this class is full.", "error")
            return redirect(url_for("classes.detail", class_id=class_id))
        if existing:
            conn.execute("UPDATE bookings SET status = 'booked', updated_at = datetime('now')"
                         " WHERE id = ?", (existing["id"],))
        else:
            conn.execute("INSERT INTO bookings (user_id, class_id) VALUES (?, ?)",
                         (g.user["id"], class_id))
        conn.execute("COMMIT")
    except sqlite3.Error:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    audit("booking_created", f"class_id={class_id}")
    flash(f"Booked: {c['title']}.", "success")
    return redirect(url_for("bookings.mine"))


@bp.route("/<int:booking_id>/cancel", methods=("POST",))
@login_required
def cancel(booking_id):
    b = query_one(
        "SELECT b.*, c.start_time, c.title FROM bookings b JOIN gym_classes c ON c.id = b.class_id"
        " WHERE b.id = ?", (booking_id,))
    if b is None:
        abort(404)
    # Object-level check prevents IDOR: members may only cancel their own bookings.
    if b["user_id"] != g.user["id"] and g.user["role"] != "admin":
        audit("access_denied", f"cancel booking id={booking_id}")
        abort(403)
    if b["status"] != "booked":
        flash("This booking is already cancelled.", "info")
    elif b["start_time"] <= now_str():
        flash("Bookings cannot be cancelled after the class has started.", "error")
    else:
        execute("UPDATE bookings SET status = 'cancelled', updated_at = datetime('now')"
                " WHERE id = ?", (booking_id,))
        audit("booking_cancelled", f"booking_id={booking_id}")
        flash(f"Cancelled booking for {b['title']}.", "success")
    if g.user["role"] == "member":
        return redirect(url_for("bookings.mine"))
    return redirect(url_for("classes.attendees", class_id=b["class_id"]))
