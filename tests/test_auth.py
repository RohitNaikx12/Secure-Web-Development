"""Authentication, session management and account security tests."""
from app.db import query_one
from conftest import PASSWORD, get_csrf, login, post


def test_register_creates_member(client, app):
    token = get_csrf(client, "/auth/register")
    r = client.post("/auth/register", data={
        "full_name": "New Person", "email": "New@Test.ie", "password": "a-long-passphrase-here",
        "confirm_password": "a-long-passphrase-here", "csrf_token": token})
    assert r.status_code == 302
    with app.app_context():
        u = query_one("SELECT * FROM users WHERE email = 'new@test.ie'")
        assert u["role"] == "member"
        assert u["password_hash"].startswith("scrypt:")       # hashed, never plaintext
        assert "a-long-passphrase-here" not in u["password_hash"]


def test_register_ignores_role_field_mass_assignment(client, app):
    token = get_csrf(client, "/auth/register")
    client.post("/auth/register", data={
        "full_name": "Sneaky", "email": "sneaky@test.ie", "password": "a-long-passphrase-here",
        "confirm_password": "a-long-passphrase-here", "role": "admin", "csrf_token": token})
    with app.app_context():
        assert query_one("SELECT role FROM users WHERE email='sneaky@test.ie'")["role"] == "member"


def test_weak_and_common_passwords_rejected(client, app):
    for pwd in ("short", "password123", "sneakypass12345"):
        token = get_csrf(client, "/auth/register")
        r = client.post("/auth/register", data={
            "full_name": "Weak", "email": "sneaky@test.ie", "password": pwd,
            "confirm_password": pwd, "csrf_token": token})
        assert r.status_code == 200
    with app.app_context():
        assert query_one("SELECT 1 FROM users WHERE email='sneaky@test.ie'") is None


def test_login_success_and_logout(client):
    assert login(client, "member@test.ie").status_code == 302
    assert client.get("/bookings/").status_code == 200
    post(client, "/auth/logout")
    assert client.get("/bookings/").status_code == 302


def test_login_generic_error_no_enumeration(client):
    r1 = login(client, "member@test.ie", "wrong-password-123").get_data(as_text=True)
    r2 = login(client, "nobody@test.ie", "wrong-password-123").get_data(as_text=True)
    assert "Invalid email or password." in r1 and "Invalid email or password." in r2


def test_account_lockout_after_failed_attempts(client, app):
    for _ in range(5):
        login(client, "member@test.ie", "wrong-password-123")
    with app.app_context():
        assert query_one("SELECT locked_until FROM users WHERE email='member@test.ie'")["locked_until"]
    # Correct password is refused while locked.
    assert login(client, "member@test.ie").status_code == 200


def test_inactive_user_cannot_login(client, app):
    with app.app_context():
        from app.db import execute
        execute("UPDATE users SET is_active = 0 WHERE email='member@test.ie'")
    assert login(client, "member@test.ie").status_code == 200


def test_session_cookie_flags(client):
    r = login(client, "member@test.ie")
    cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie


def test_session_fixation_prevented(client):
    get_csrf(client, "/auth/login")
    with client.session_transaction() as s:
        before = s.get("_csrf")
    login(client, "member@test.ie")
    with client.session_transaction() as s:
        assert s.get("_csrf") != before          # token rotated on login
        assert s.get("user_id") is not None


def test_idle_timeout(client):
    login(client, "member@test.ie")
    with client.session_transaction() as s:
        s["last_seen"] = 0
    assert client.get("/bookings/").status_code == 302


def test_password_change_revokes_other_sessions(app):
    c1, c2 = app.test_client(), app.test_client()
    login(c1, "member@test.ie")
    login(c2, "member@test.ie")
    r = post(c1, "/auth/profile/password", {"current_password": PASSWORD,
             "new_password": "Brand-New-Passphrase-9", "confirm_password": "Brand-New-Passphrase-9"})
    assert r.status_code == 302
    assert c1.get("/bookings/").status_code == 200     # current session kept
    assert c2.get("/bookings/").status_code == 302     # other session revoked


def test_open_redirect_blocked(client):
    token = get_csrf(client, "/auth/login")
    r = client.post("/auth/login?next=//evil.example", data={
        "email": "member@test.ie", "password": PASSWORD, "csrf_token": token})
    assert "evil.example" not in r.headers["Location"]


def test_self_delete_account(client, app):
    login(client, "member2@test.ie")
    r = post(client, "/auth/profile/delete", {"password": PASSWORD})
    assert r.status_code == 302
    with app.app_context():
        assert query_one("SELECT 1 FROM users WHERE email='member2@test.ie'") is None
