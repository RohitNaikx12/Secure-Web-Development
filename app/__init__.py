"""GymBook - a secure gym class booking web application."""
import logging
import os
import secrets
from datetime import datetime, timedelta

from flask import Flask, redirect, render_template, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

from . import db
from .security import init_security


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    env = os.environ.get("APP_ENV", "development")
    secret = os.environ.get("SECRET_KEY")
    if not secret:
        if env == "production":
            raise RuntimeError("SECRET_KEY environment variable must be set in production.")
        secret = secrets.token_hex(32)
        app.logger.warning("SECRET_KEY not set: using a random key (sessions reset on restart).")

    secure_default = "1" if env == "production" else "0"
    secure_cookie = os.environ.get("SESSION_COOKIE_SECURE", secure_default) == "1"

    app.config.from_mapping(
        APP_ENV=env,
        SECRET_KEY=secret,
        DATABASE=os.environ.get("DATABASE_PATH", os.path.join(app.instance_path, "gymbook.sqlite")),
        # Cookie hardening: __Host- prefix requires Secure + Path=/ and no Domain.
        SESSION_COOKIE_NAME="__Host-gymbook" if secure_cookie else "gymbook_session",
        SESSION_COOKIE_SECURE=secure_cookie,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(hours=2),   # absolute lifetime
        IDLE_TIMEOUT_SECONDS=30 * 60,                   # idle timeout
        MAX_CONTENT_LENGTH=64 * 1024,                   # reject oversized bodies
        MAX_FAILED_LOGINS=5,
        LOCKOUT_SECONDS=15 * 60,
        RATELIMIT_ENABLED=True,
    )
    if test_config:
        app.config.update(test_config)

    # Trust X-Forwarded-* only when explicitly deployed behind a proxy.
    proxies = int(os.environ.get("TRUSTED_PROXY_COUNT", "0"))
    if proxies:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies, x_proto=proxies)

    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    db.init_app(app)
    init_security(app)

    from . import admin, auth, bookings, classes
    app.register_blueprint(auth.bp)
    app.register_blueprint(classes.bp)
    app.register_blueprint(bookings.bp)
    app.register_blueprint(admin.bp)

    @app.route("/")
    def index():
        return redirect(url_for("classes.list_classes"))

    @app.template_filter("dt")
    def format_dt(value):
        try:
            return datetime.strptime(value, "%Y-%m-%d %H:%M").strftime("%a %d %b %Y, %H:%M")
        except (TypeError, ValueError):
            return value

    @app.template_filter("dt_input")
    def format_dt_input(value):
        return (value or "").replace(" ", "T")

    # Generic error pages: no stack traces or internals are disclosed.
    messages = {
        400: "The request could not be processed.",
        403: "You do not have permission to access this page.",
        404: "The page you requested was not found.",
        405: "That action is not allowed.",
        413: "The request was too large.",
        429: "Too many attempts. Please wait a few minutes and try again.",
        500: "Something went wrong on our side.",
    }

    def make_handler(code):
        def handler(err):
            detail = getattr(err, "description", None) if code == 400 else None
            return render_template("error.html", code=code,
                                   message=detail or messages[code]), code
        return handler

    for code in messages:
        app.register_error_handler(code, make_handler(code))

    with app.app_context():
        db.init_db()

    return app
