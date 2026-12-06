"""Tests for injection, XSS, CSRF, headers, rate limiting and error handling."""
from app.db import execute, query_one
from conftest import get_csrf, login, post


def test_csrf_missing_token_rejected(as_role, app):
    c = as_role("member")
    r = c.post(f"/bookings/class/{app.ids['class2']}")           # no token
    assert r.status_code == 400
    with app.app_context():
        assert query_one("SELECT 1 FROM bookings") is None
        assert query_one("SELECT 1 FROM audit_log WHERE action='csrf_failure'")


def test_csrf_wrong_token_rejected(as_role, app):
    c = as_role("member")
    r = c.post(f"/bookings/class/{app.ids['class2']}", data={"csrf_token": "forged"})
    assert r.status_code == 400


def test_sql_injection_login_bypass_fails(client):
    token = get_csrf(client)
    r = client.post("/auth/login", data={"email": "' OR '1'='1' --", "password": "' OR '1'='1",
                                         "csrf_token": token})
    assert r.status_code == 200 and "Invalid email or password." in r.get_data(as_text=True)


def test_sql_injection_in_search_is_inert(client):
    r = client.get("/classes/?q=%27%20UNION%20SELECT%20password_hash,1,1,1,1,1,1,1,1,1,1%20FROM%20users--")
    assert r.status_code == 200
    assert "scrypt:" not in r.get_data(as_text=True)


def test_like_wildcards_escaped(client):
    body = client.get("/classes/?q=%25").get_data(as_text=True)   # '%' should match literally
    assert "Spin" not in body


def test_stored_xss_escaped(as_role, app):
    with app.app_context():
        execute("UPDATE gym_classes SET description=? WHERE id=?",
                ("<script>alert(1)</script>", app.ids["class"]))
    body = as_role("member").get(f"/classes/{app.ids['class']}").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body


def test_reflected_xss_in_search_escaped(client):
    body = client.get('/classes/?q="><img src=x onerror=alert(1)>').get_data(as_text=True)
    assert "<img src=x" not in body


def test_security_headers_present(client):
    h = client.get("/classes/").headers
    assert "default-src 'self'" in h["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["X-Frame-Options"] == "DENY"
    assert "Referrer-Policy" in h and "Permissions-Policy" in h


def test_authenticated_pages_not_cached(as_role):
    assert as_role("member").get("/bookings/").headers.get("Cache-Control") == "no-store"


def test_404_does_not_leak_internals(client):
    r = client.get("/classes/99999")
    assert r.status_code == 404 and "Traceback" not in r.get_data(as_text=True)


def test_state_change_requires_post(as_role, app):
    c = as_role("admin")
    assert c.get(f"/classes/{app.ids['class']}/delete").status_code == 405


def test_oversized_request_rejected(client):
    token = get_csrf(client)
    r = client.post("/auth/login", data={"email": "a" * 70000, "password": "x", "csrf_token": token})
    assert r.status_code == 413


def test_login_rate_limited(app):
    app.config["RATELIMIT_ENABLED"] = True
    c = app.test_client()
    codes = [login(c, "nobody@test.ie", "wrong-password-123").status_code for _ in range(11)]
    assert codes[-1] == 429
    with app.app_context():
        assert query_one("SELECT 1 FROM audit_log WHERE action='rate_limited'")


def test_security_events_audited(client, app):
    login(client, "member@test.ie", "wrong-password-123")
    login(client, "member@test.ie")
    with app.app_context():
        actions = {r[0] for r in __import__("app.db", fromlist=["x"]).query_all(
            "SELECT action FROM audit_log")}
    assert {"login_failed", "login_success"} <= actions
