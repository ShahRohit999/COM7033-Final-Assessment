"""Shared helper for issuing one-time temporary passwords (used by admin and by staff managing students)."""
import secrets

from flask import render_template

from . import security, users_repo


def temp_password_page(user_id, email):
    """Show a one-time temporary password directly in the response (never stored in session/flash)."""
    temp = secrets.token_urlsafe(12)
    users_repo.set_password(user_id, security.hash_password(temp), must_change=True)
    return render_template("admin/temp_password.html", email=email, temp_password=temp)
