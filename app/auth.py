"""Authentication routes: register, login, logout, change password."""
import sqlite3
import time

from flask import (Blueprint, current_app, flash, g, redirect, render_template,
                   request, session, url_for)

from . import audit, security, users_repo, validators
from .constants import MAX_PASSWORD_LENGTH

bp = Blueprint("auth", __name__)

# One message for every failure mode so attackers cannot tell which accounts exist or are locked.
GENERIC_LOGIN_ERROR = "Invalid email or password, or the account is unavailable."


@bp.route("/register", methods=["GET", "POST"])
@security.rate_limit("register")
def register():
    if g.user:
        return redirect(url_for("main.dashboard"))
    form, errors = {}, []
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("full_name", "email", "student_id", "course")}
        clean, errors = validators.validate_registration(
            request.form, current_app.config.get("ALLOWED_STUDENT_EMAIL_DOMAIN", ""))
        if not errors:
            try:
                uid = users_repo.create_user(
                    email=clean["email"], full_name=clean["full_name"], role="student",
                    password_hash=security.hash_password(clean["password"]),
                    student_id=clean["student_id"], course=clean["course"],
                    approval_status="pending" if current_app.config["STUDENT_APPROVAL_REQUIRED"] else "approved")
            except sqlite3.IntegrityError:
                # Do not reveal whether the email or student ID is already registered.
                audit.log("user.register", "failure", detail="duplicate identity")
                errors = ["We could not create an account with those details. "
                          "If you have already registered, please sign in."]
            else:
                audit.log("user.register", target_type="user", target_id=uid,
                          actor={"id": uid, "role": "student"})
                if current_app.config["STUDENT_APPROVAL_REQUIRED"]:
                    flash("Account created. A member of Student Support must approve it before you can sign in.",
                          "success")
                else:
                    flash("Account created. You can now sign in.", "success")
                return redirect(url_for("auth.login"))
    return render_template("auth/register.html", form=form, errors=errors)


@bp.route("/login", methods=["GET", "POST"])
@security.rate_limit("login")
def login():
    if g.user:
        return redirect(url_for("main.dashboard"))
    if request.method == "GET":
        return render_template("auth/login.html", errors=[], email="")

    email = request.form.get("email", "").strip().lower()[:254]
    password = request.form.get("password", "")[:MAX_PASSWORD_LENGTH + 1]
    cfg = current_app.config
    user = users_repo.get_by_email(email)

    def failed():
        return render_template("auth/login.html", errors=[GENERIC_LOGIN_ERROR], email=email)

    if user is None:
        security.burn_password_check(password)
        audit.log("auth.login", "failure", detail="unknown account")  # attempted email is not logged
        return failed()
    if users_repo.is_locked(user):
        security.burn_password_check(password)
        audit.log("auth.login", "denied", target_type="user", target_id=user["id"],
                  detail="account locked", actor=user)
        return failed()
    if not security.verify_password(user["password_hash"], password) or not user["is_active"]:
        locked = users_repo.register_failed_login(user["id"], cfg["MAX_FAILED_LOGINS"], cfg["LOCKOUT_MINUTES"])
        audit.log("auth.login", "failure", target_type="user", target_id=user["id"],
                  detail="bad credentials or inactive", actor=user)
        if locked:
            audit.log("auth.lockout", "denied", target_type="user", target_id=user["id"], actor=user)
        return failed()

    if user["approval_status"] != "approved":
        # Only reached with the correct password, so this message cannot be used to probe for accounts.
        audit.log("auth.login", "denied", target_type="user", target_id=user["id"],
                  detail=f"account {user['approval_status']}", actor=user)
        msg = ("Your registration is awaiting approval by Student Support. You will be able to sign in once it "
               "has been approved." if user["approval_status"] == "pending" else
               "Your registration was not approved. Please contact Student Support.")
        return render_template("auth/login.html", errors=[msg], email=email)

    users_repo.record_successful_login(user["id"])
    session.clear()  # new session on privilege change: prevents session fixation
    now = time.time()
    session.update(uid=user["id"], tv=user["token_version"], issued=now, last_seen=now)
    audit.log("auth.login", target_type="user", target_id=user["id"], actor=user)
    return redirect(url_for("main.dashboard"))


@bp.route("/logout", methods=["POST"])
def logout():
    if g.user:
        audit.log("auth.logout", target_type="user", target_id=g.user["id"])
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/account/password", methods=["GET", "POST"])
@security.login_required
@security.rate_limit("password", per_user=True)
def change_password():
    errors = []
    if request.method == "POST":
        current = request.form.get("current_password", "")[:MAX_PASSWORD_LENGTH + 1]
        new = request.form.get("new_password", "")
        if not security.verify_password(g.user["password_hash"], current):
            errors.append("Your current password is incorrect.")
        if new != request.form.get("new_password_confirm", ""):
            errors.append("New passwords do not match.")
        if new == current:
            errors.append("Choose a password different from your current one.")
        errors += validators.validate_password_strength(new, g.user["email"], g.user["full_name"])
        if errors:
            audit.log("auth.password_change", "failure", target_type="user", target_id=g.user["id"])
        else:
            users_repo.set_password(g.user["id"], security.hash_password(new))
            audit.log("auth.password_change", target_type="user", target_id=g.user["id"])
            fresh = users_repo.get_user(g.user["id"])
            session.clear()
            now = time.time()
            session.update(uid=fresh["id"], tv=fresh["token_version"], issued=now, last_seen=now)
            flash("Password updated. Other sessions have been signed out.", "success")
            return redirect(url_for("main.dashboard"))
    return render_template("auth/change_password.html", errors=errors, forced=bool(g.user["must_change_password"]))
