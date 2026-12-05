"""Server-side input validation (allow-list approach). Every function returns (clean_values, errors)."""
import re
import unicodedata

from .constants import (CATEGORIES, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH,
                        ROLES)

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_STUDENT_ID = re.compile(r"^[A-Za-z0-9]{6,12}$")
_NAME = re.compile(r"^[^\W\d_](?:[^\W\d_]|[ .'\-])*$", re.UNICODE)

_COMMON_PASSWORDS = {
    "password1234", "password12345", "passwordpassword", "123456789012", "1234567890123",
    "qwertyuiopas", "qwertyuiop12", "letmein123456", "welcome12345", "iloveyou1234",
    "administrator", "changeme1234", "abcdefghijkl", "111111111111", "000000000000",
}


def clean_text(value, *, label, min_len, max_len, multiline=False):
    """Normalise and validate a free-text field. Returns (clean, error_or_None)."""
    text = unicodedata.normalize("NFC", (value or "").replace("\r\n", "\n").strip())
    if _CONTROL.search(text):
        return text, f"{label} contains invalid characters."
    if not multiline and "\n" in text:
        return text, f"{label} must be a single line."
    if len(text) < min_len:
        return text, f"{label} must be at least {min_len} characters."
    if len(text) > max_len:
        return text, f"{label} must be at most {max_len} characters."
    return text, None


def validate_password_strength(password, email="", name=""):
    """NIST SP 800-63B style: length first, block weak/contextual passwords. Returns error list."""
    errors = []
    if len(password) < MIN_PASSWORD_LENGTH:
        errors.append(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    if len(password) > MAX_PASSWORD_LENGTH:
        errors.append(f"Password must be at most {MAX_PASSWORD_LENGTH} characters.")
    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS or len(set(password)) < 5:
        errors.append("That password is too common or too repetitive.")
    local = email.split("@")[0].lower()
    if len(local) >= 4 and local in lowered:
        errors.append("Password must not contain your email name.")
    for part in re.split(r"[ .'\-]+", name.lower()):
        if len(part) >= 4 and part in lowered:
            errors.append("Password must not contain your name.")
            break
    return errors


def _common_identity(form):
    errors = []
    name, err = clean_text(form.get("full_name"), label="Full name", min_len=2, max_len=100)
    if err:
        errors.append(err)
    elif not _NAME.match(name):
        errors.append("Full name may only contain letters, spaces, hyphens, apostrophes and full stops.")
    email = (form.get("email") or "").strip().lower()
    if len(email) > 254 or not _EMAIL.match(email):
        errors.append("Enter a valid email address.")
    return name, email, errors


def _student_fields(form):
    errors = []
    sid = (form.get("student_id") or "").strip().upper()
    if not _STUDENT_ID.match(sid):
        errors.append("Student ID must be 6-12 letters or digits.")
    course, err = clean_text(form.get("course"), label="Course", min_len=2, max_len=120)
    if err:
        errors.append(err)
    return sid, course, errors


def validate_registration(form, allowed_domain=""):
    name, email, errors = _common_identity(form)
    sid, course, more = _student_fields(form)
    errors += more
    if allowed_domain and not email.endswith("@" + allowed_domain.lower()):
        errors.append(f"Please register with your @{allowed_domain} email address.")
    password = form.get("password") or ""
    if password != (form.get("password_confirm") or ""):
        errors.append("Passwords do not match.")
    errors += validate_password_strength(password, email, name)
    clean = {"full_name": name, "email": email, "student_id": sid, "course": course, "password": password}
    return clean, errors


def validate_admin_user(form):
    name, email, errors = _common_identity(form)
    role = form.get("role")
    sid = course = None
    if role not in ROLES:
        errors.append("Choose a valid role.")
    elif role == "student":
        sid, course, more = _student_fields(form)
        errors += more
    return {"full_name": name, "email": email, "role": role, "student_id": sid, "course": course}, errors


def validate_case(form):
    errors = []
    category = form.get("category")
    if category not in CATEGORIES:
        errors.append("Choose a valid support category.")
    title, err = clean_text(form.get("title"), label="Title", min_len=5, max_len=120)
    if err:
        errors.append(err)
    desc, err = clean_text(form.get("description"), label="Description", min_len=20, max_len=5000, multiline=True)
    if err:
        errors.append(err)
    return {"category": category, "title": title, "description": desc}, errors


def validate_message(value, label="Message"):
    text, err = clean_text(value, label=label, min_len=1, max_len=5000, multiline=True)
    return text, ([err] if err else [])


def validate_profile(form, role):
    """Edit identity details. Students also have a student ID and course; staff/admin do not."""
    name, email, errors = _common_identity(form)
    sid = course = None
    if role == "student":
        sid, course, more = _student_fields(form)
        errors += more
    return {"full_name": name, "email": email, "student_id": sid, "course": course}, errors


def validate_reason(value, label="Reason"):
    """A required explanation for approving/rejecting something (5-1000 characters)."""
    text, err = clean_text(value, label=label, min_len=5, max_len=1000, multiline=True)
    return text, ([err] if err else [])
