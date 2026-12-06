"""Booking business rules."""
from app.db import execute, query_one
from conftest import post


def test_book_and_cancel(as_role, app):
    c = as_role("member")
    assert post(c, f"/bookings/class/{app.ids['class2']}").status_code == 302
    assert "Yoga" in c.get("/bookings/").get_data(as_text=True)
    with app.app_context():
        bid = query_one("SELECT id FROM bookings WHERE user_id=?", (app.ids["member"],))["id"]
    post(c, f"/bookings/{bid}/cancel")
    with app.app_context():
        assert query_one("SELECT status FROM bookings WHERE id=?", (bid,))["status"] == "cancelled"
    # Re-booking reuses the row.
    post(c, f"/bookings/class/{app.ids['class2']}")
    with app.app_context():
        assert query_one("SELECT status FROM bookings WHERE id=?", (bid,))["status"] == "booked"


def test_capacity_enforced(app):
    c1, c2 = app.test_client(), app.test_client()
    from conftest import login
    login(c1, "member@test.ie")
    login(c2, "member2@test.ie")
    post(c1, f"/bookings/class/{app.ids['class']}")       # capacity 1
    post(c2, f"/bookings/class/{app.ids['class']}")
    with app.app_context():
        n = query_one("SELECT COUNT(*) n FROM bookings WHERE class_id=? AND status='booked'",
                      (app.ids["class"],))["n"]
    assert n == 1


def test_double_booking_prevented(as_role, app):
    c = as_role("member")
    post(c, f"/bookings/class/{app.ids['class2']}")
    post(c, f"/bookings/class/{app.ids['class2']}")
    with app.app_context():
        assert query_one("SELECT COUNT(*) n FROM bookings WHERE user_id=?",
                         (app.ids["member"],))["n"] == 1


def test_cannot_book_past_class(as_role, app):
    with app.app_context():
        execute("UPDATE gym_classes SET start_time='2000-01-01 10:00' WHERE id=?", (app.ids["class2"],))
    c = as_role("member")
    post(c, f"/bookings/class/{app.ids['class2']}")
    with app.app_context():
        assert query_one("SELECT 1 FROM bookings WHERE class_id=?", (app.ids["class2"],)) is None


def test_capacity_cannot_drop_below_bookings(app):
    from conftest import future_input, login
    m = app.test_client(); login(m, "member@test.ie")
    post(m, f"/bookings/class/{app.ids['class2']}")
    m2 = app.test_client(); login(m2, "member2@test.ie")
    post(m2, f"/bookings/class/{app.ids['class2']}")
    t = app.test_client(); login(t, "trainer2@test.ie")
    post(t, f"/classes/{app.ids['class2']}/edit", {"title": "Yoga", "location": "Studio B",
         "start_time": future_input(), "duration_min": "60", "capacity": "1"})
    with app.app_context():
        assert query_one("SELECT capacity FROM gym_classes WHERE id=?", (app.ids["class2"],))["capacity"] == 10


def test_invalid_class_input_rejected(as_role, app):
    c = as_role("trainer")
    bad = {"title": "x", "location": "", "start_time": "2000-01-01T10:00",
           "duration_min": "-5", "capacity": "100000"}
    r = post(c, "/classes/new", bad)
    assert r.status_code == 200
    with app.app_context():
        assert query_one("SELECT COUNT(*) n FROM gym_classes")["n"] == 2
