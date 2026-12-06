"""Shared pytest fixtures: isolated database per test, seeded users and helpers."""
import re
from datetime import datetime, timedelta

import pytest

from app import create_app
from app.db import create_user, execute

PASSWORD = "Correct-Horse-Battery-42"


@pytest.fixture
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "SECRET_KEY": "test-secret",
        "DATABASE": str(tmp_path / "test.sqlite"),
        "RATELIMIT_ENABLED": False,
    })
    with app.app_context():
        from app.db import init_db
        init_db()
        ids = {
            "admin": create_user("admin@test.ie", "Ada Admin", PASSWORD, "admin"),
            "trainer": create_user("trainer@test.ie", "Tara Trainer", PASSWORD, "trainer"),
            "trainer2": create_user("trainer2@test.ie", "Tom Coach", PASSWORD, "trainer"),
            "member": create_user("member@test.ie", "Mia Member", PASSWORD, "member"),
            "member2": create_user("member2@test.ie", "Max Member", PASSWORD, "member"),
        }
        start = (datetime.now() + timedelta(days=2)).strftime("%Y-%m-%d %H:%M")
        ids["class"] = execute(
            "INSERT INTO gym_classes (title, description, trainer_id, location, start_time,"
            " duration_min, capacity) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("Spin", "Bring water", ids["trainer"], "Studio A", start, 45, 1))
        ids["class2"] = execute(
            "INSERT INTO gym_classes (title, description, trainer_id, location, start_time,"
            " duration_min, capacity) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ("Yoga", "", ids["trainer2"], "Studio B", start, 60, 10))
    app.ids = ids
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def get_csrf(client, path="/auth/login"):
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, f"no CSRF token on {path}"
    return m.group(1)


def post(client, path, data=None, token_from="/classes/", **kw):
    data = dict(data or {})
    data.setdefault("csrf_token", get_csrf(client, token_from))
    return client.post(path, data=data, **kw)


def login(client, email, password=PASSWORD):
    token = get_csrf(client, "/auth/login")
    return client.post("/auth/login", data={"email": email, "password": password,
                                            "csrf_token": token})


@pytest.fixture
def as_role(client):
    def _login(role):
        resp = login(client, f"{role}@test.ie")
        assert resp.status_code == 302, f"login failed for {role}"
        return client
    return _login


def future_input(days=3):
    return (datetime.now() + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M")
