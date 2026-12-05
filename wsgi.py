"""Production WSGI entry point, e.g.:  gunicorn -w 1 -b 127.0.0.1:8000 wsgi:app
Set APP_ENV=production and SECRET_KEY before starting."""
from app import create_app

app = create_app()
