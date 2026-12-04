"""Server-side input validation (allow-list approach).

Every function returns a list of human-readable error strings; an empty list
means the input is valid. Client-side HTML attributes (maxlength, required)
are for usability only and are never trusted.
"""
import re
from datetime import datetime, timedelta

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$")
NAME_RE = re.compile(r"^[A-Za-zÀ-ɏ][A-Za-zÀ-ɏ '\-.]{0,79}$")
TEXT_RE = re.compile(r"^[^\x00-\x08\x0B\x0C\x0E-\x1F\x7F]*$")  # no control chars
ROLES = ("member", "trainer", "admin")

# Small blocklist of very common passwords (NIST SP 800-63B recommends
# checking new passwords against known-compromised values).
COMMON_PASSWORDS = {
    "password", "password1", "password123", "123456789012", "qwertyuiop",
    "letmein12345", "welcome12345", "iloveyou1234", "passw0rd1234",
    "administrator", "gymbook12345", "abcdefghijkl", "111111111111",
    "qwerty123456", "football1234", "changeme1234",
}


def validate_email(email):
    email = (email or "").strip()
    if not email or len(email) > 254 or not EMAIL_RE.match(email):
        return ["Enter a valid email address."]
    return []


def validate_name(name):
    name = (name or "").strip()
    if not NAME_RE.match(name):
        return ["Name must be 1-80 letters (spaces, hyphens, apostrophes and full stops allowed)."]
    return []


def validate_password(password, email=""):
    """Length-based policy with a blocklist, per NIST SP 800-63B."""
    errors = []
    password = password or ""
    if len(password) < 12:
        errors.append("Password must be at least 12 characters.")
    if len(password) > 128:
        errors.append("Password must be at most 128 characters.")
    if password.lower() in COMMON_PASSWORDS:
        errors.append("That password is too common.")
    local = (email or "").split("@")[0].lower()
    if len(local) >= 4 and local in password.lower():
        errors.append("Password must not contain your email name.")
    return errors


def validate_role(role):
    return [] if role in ROLES else ["Invalid role."]


def parse_int(value, lo, hi, label):
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return None, [f"{label} must be a whole number."]
    if not lo <= n <= hi:
        return None, [f"{label} must be between {lo} and {hi}."]
    return n, []


def validate_class_form(form, now=None):
    """Validate the create/edit class form. Returns (clean_data, errors)."""
    now = now or datetime.now()
    errors, data = [], {}

    title = (form.get("title") or "").strip()
    if not 3 <= len(title) <= 100 or not TEXT_RE.match(title):
        errors.append("Title must be 3-100 characters.")
    data["title"] = title

    desc = (form.get("description") or "").strip()
    if len(desc) > 1000 or not TEXT_RE.match(desc.replace("\n", "").replace("\r", "")):
        errors.append("Description must be at most 1000 characters.")
    data["description"] = desc

    loc = (form.get("location") or "").strip()
    if not 2 <= len(loc) <= 80 or not TEXT_RE.match(loc):
        errors.append("Location must be 2-80 characters.")
    data["location"] = loc

    raw = (form.get("start_time") or "").strip()
    try:
        start = datetime.strptime(raw, "%Y-%m-%dT%H:%M")
        if start <= now:
            errors.append("Start time must be in the future.")
        elif start > now + timedelta(days=365):
            errors.append("Start time must be within the next 12 months.")
        data["start_time"] = start.strftime("%Y-%m-%d %H:%M")
    except ValueError:
        errors.append("Enter a valid start date and time.")

    data["duration_min"], e = parse_int(form.get("duration_min"), 15, 240, "Duration (minutes)")
    errors += e
    data["capacity"], e = parse_int(form.get("capacity"), 1, 100, "Capacity")
    errors += e
    return data, errors


def safe_next_url(target):
    """Prevent open redirects: allow only local, path-relative URLs."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    return target
