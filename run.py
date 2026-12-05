"""Local development entry point: python run.py

Uses Flask's development server over HTTP, so the Secure cookie flag is off.
For production use a WSGI server (see wsgi.py and README).
"""
import os

os.environ.setdefault("SESSION_COOKIE_SECURE", "0")

from app import create_app  # noqa: E402

app = create_app()

if __name__ == "__main__":
    # debug=False: the Werkzeug debugger allows code execution and must never be exposed.
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
