"""Data-access layer: SQLite connection handling and CLI commands.

All SQL in the application uses parameterised queries (``?`` placeholders);
user input is never concatenated into SQL strings.
"""
import secrets
import sqlite3
from datetime import datetime, timedelta

import click
from flask import current_app, g
from werkzeug.security import generate_password_hash


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        # isolation_level=None -> autocommit; multi-statement work uses
        # explicit BEGIN IMMEDIATE transactions (see bookings.book_class).
        conn = sqlite3.connect(current_app.config["DATABASE"], isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def query_one(sql, params=()):
    return get_db().execute(sql, params).fetchone()


def query_all(sql, params=()):
    return get_db().execute(sql, params).fetchall()


def execute(sql, params=()):
    cur = get_db().execute(sql, params)
    return cur.lastrowid


def init_db():
    with current_app.open_resource("schema.sql") as f:
        get_db().executescript(f.read().decode("utf-8"))


def create_user(email, full_name, password, role="member"):
    return execute(
        "INSERT INTO users (email, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
        (email.strip().lower(), full_name.strip(), generate_password_hash(password), role),
    )


# ---------------------------------------------------------------- CLI ----

@click.command("init-db")
def init_db_command():
    """Create database tables (safe to run repeatedly)."""
    init_db()
    click.echo("Database initialised.")


@click.command("create-admin")
@click.option("--email", prompt=True)
@click.option("--name", prompt="Full name")
def create_admin_command(email, name):
    """Create an administrator account (password entered interactively)."""
    from .validators import validate_email, validate_name, validate_password

    password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    errors = validate_email(email) + validate_name(name) + validate_password(password, email)
    if errors:
        raise click.ClickException("; ".join(errors))
    init_db()
    if query_one("SELECT 1 FROM users WHERE email = ?", (email.lower(),)):
        raise click.ClickException("A user with that email already exists.")
    create_user(email, name, password, role="admin")
    click.echo(f"Admin {email} created.")


@click.command("seed-demo")
@click.option("--password", envvar="DEMO_PASSWORD", default=None,
              help="Password for all demo accounts (default: random per account).")
def seed_demo_command(password):
    """Create demo accounts and sample classes for local testing/demonstration."""
    from .validators import validate_password

    init_db()
    accounts = [
        ("admin@gymbook.local", "Alex Admin", "admin"),
        ("trainer@gymbook.local", "Tara Trainer", "trainer"),
        ("trainer2@gymbook.local", "Tom Coach", "trainer"),
        ("member@gymbook.local", "Mia Member", "member"),
        ("member2@gymbook.local", "Max Member", "member"),
    ]
    click.echo("Demo accounts (store these somewhere safe; they are not shown again):")
    ids = {}
    for email, name, role in accounts:
        row = query_one("SELECT id FROM users WHERE email = ?", (email,))
        if row:
            ids[email] = row["id"]
            click.echo(f"  {role:8} {email}  (already exists)")
            continue
        pwd = password or secrets.token_urlsafe(12)
        errs = validate_password(pwd, email)
        if errs:
            raise click.ClickException("Demo password rejected: " + "; ".join(errs))
        ids[email] = create_user(email, name, pwd, role)
        click.echo(f"  {role:8} {email}  password: {pwd}")

    if query_one("SELECT COUNT(*) AS n FROM gym_classes")["n"] == 0:
        base = datetime.now().replace(minute=0, second=0, microsecond=0) + timedelta(days=1)
        samples = [
            ("Morning HIIT", "High-intensity interval training.", "trainer@gymbook.local", "Studio A", 0, 7, 45, 12),
            ("Yoga Flow", "Vinyasa yoga for all levels.", "trainer2@gymbook.local", "Studio B", 0, 18, 60, 15),
            ("Spin Class", "Indoor cycling, bring water.", "trainer@gymbook.local", "Cycle Room", 1, 12, 45, 20),
            ("Strength Basics", "Intro to barbell lifts.", "trainer2@gymbook.local", "Weights Floor", 2, 17, 60, 8),
            ("Pilates", "Core strength and posture.", "trainer2@gymbook.local", "Studio B", 3, 9, 50, 10),
            ("Boxing Fit", "Pad work and conditioning.", "trainer@gymbook.local", "Studio A", 4, 19, 60, 2),
        ]
        for title, desc, trainer, loc, day, hour, dur, cap in samples:
            start = (base + timedelta(days=day)).replace(hour=hour).strftime("%Y-%m-%d %H:%M")
            execute(
                "INSERT INTO gym_classes (title, description, trainer_id, location, start_time,"
                " duration_min, capacity) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (title, desc, ids[trainer], loc, start, dur, cap),
            )
        click.echo(f"Created {len(samples)} sample classes.")


def init_app(app):
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
    app.cli.add_command(create_admin_command)
    app.cli.add_command(seed_demo_command)
