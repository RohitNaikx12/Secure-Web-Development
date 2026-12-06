"""Role-based and object-level access control (OWASP A01) tests."""
from app.db import query_one
from conftest import future_input, login, post

CLASS_FORM = {"title": "Boxing", "description": "Pads", "location": "Studio C",
              "duration_min": "60", "capacity": "8"}


def test_anonymous_redirected_to_login(client):
    for path in ("/bookings/", "/classes/new", "/admin/users", "/auth/profile"):
        r = client.get(path)
        assert r.status_code == 302 and "/auth/login" in r.headers["Location"]


def test_member_cannot_access_admin_or_trainer_pages(as_role):
    c = as_role("member")
    for path in ("/admin/users", "/admin/audit", "/classes/new", "/classes/teaching"):
        assert c.get(path).status_code == 403


def test_trainer_cannot_access_admin(as_role):
    c = as_role("trainer")
    assert c.get("/admin/users").status_code == 403


def test_trainer_creates_class_owned_by_self(as_role, app):
    c = as_role("trainer")
    # Even if a trainer submits another trainer_id, ownership is forced server-side.
    data = dict(CLASS_FORM, start_time=future_input(), trainer_id=str(app.ids["trainer2"]))
    assert post(c, "/classes/new", data).status_code == 302
    with app.app_context():
        row = query_one("SELECT trainer_id FROM gym_classes WHERE title='Boxing'")
        assert row["trainer_id"] == app.ids["trainer"]


def test_trainer_cannot_edit_or_delete_other_trainers_class(as_role, app):
    c = as_role("trainer")
    other = app.ids["class2"]                     # owned by trainer2
    assert c.get(f"/classes/{other}/edit").status_code == 403
    assert post(c, f"/classes/{other}/delete").status_code == 403
    assert c.get(f"/classes/{other}/attendees").status_code == 403


def test_trainer_can_edit_own_class(as_role, app):
    c = as_role("trainer")
    cid = app.ids["class"]
    data = dict(CLASS_FORM, title="Spin Plus", start_time=future_input(), capacity="5")
    assert post(c, f"/classes/{cid}/edit", data).status_code == 302
    with app.app_context():
        assert query_one("SELECT title FROM gym_classes WHERE id=?", (cid,))["title"] == "Spin Plus"


def test_admin_can_delete_any_class(as_role, app):
    c = as_role("admin")
    assert post(c, f"/classes/{app.ids['class2']}/delete").status_code == 302
    with app.app_context():
        assert query_one("SELECT 1 FROM gym_classes WHERE id=?", (app.ids["class2"],)) is None


def test_member_cannot_cancel_another_members_booking_idor(app):
    c1, c2 = app.test_client(), app.test_client()
    login(c1, "member@test.ie")
    post(c1, f"/bookings/class/{app.ids['class2']}")
    with app.app_context():
        bid = query_one("SELECT id FROM bookings WHERE user_id=?", (app.ids["member"],))["id"]
    login(c2, "member2@test.ie")
    assert post(c2, f"/bookings/{bid}/cancel").status_code == 403
    with app.app_context():
        assert query_one("SELECT status FROM bookings WHERE id=?", (bid,))["status"] == "booked"


def test_only_members_can_book(as_role, app):
    c = as_role("trainer")
    assert post(c, f"/bookings/class/{app.ids['class']}").status_code == 403


def test_admin_role_change_takes_effect_immediately(app):
    member, admin = app.test_client(), app.test_client()
    login(member, "member@test.ie")
    login(admin, "admin@test.ie")
    assert post(admin, f"/admin/users/{app.ids['member']}/role", {"role": "trainer"}).status_code == 302
    # Existing session was revoked by session_version bump.
    assert member.get("/bookings/").status_code == 302


def test_admin_cannot_demote_or_delete_self(as_role, app):
    c = as_role("admin")
    post(c, f"/admin/users/{app.ids['admin']}/role", {"role": "member"})
    post(c, f"/admin/users/{app.ids['admin']}/delete")
    with app.app_context():
        assert query_one("SELECT role FROM users WHERE id=?", (app.ids["admin"],))["role"] == "admin"


def test_admin_rejects_invalid_role(as_role, app):
    c = as_role("admin")
    assert post(c, f"/admin/users/{app.ids['member']}/role", {"role": "superuser"}).status_code == 400


def test_admin_creates_and_deactivates_user(as_role, app):
    c = as_role("admin")
    post(c, "/admin/users/new", {"full_name": "Nora New", "email": "nora@test.ie",
                                 "role": "trainer", "password": "Initial-Pass-1234"})
    with app.app_context():
        uid = query_one("SELECT id, role FROM users WHERE email='nora@test.ie'")
        assert uid["role"] == "trainer"
    post(c, f"/admin/users/{uid['id']}/toggle-active")
    with app.app_context():
        assert query_one("SELECT is_active FROM users WHERE id=?", (uid["id"],))["is_active"] == 0
