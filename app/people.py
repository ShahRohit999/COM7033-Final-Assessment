"""Student account management for staff and administrators.

Staff and admins control every student account: create, view, edit name/email/ID/course, approve or reject
registrations, disable/enable, reset passwords, and see each student's requests. Every action is audited
(field *names* are logged, never the values).
"""
import secrets
import sqlite3

from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   request, url_for)

from . import audit, cases_repo, credentials, security, users_repo, validators
from .constants import APPROVAL_STATES, PER_PAGE
from .security import decrypt_field, roles_required
from .utils import parse_page

bp = Blueprint("people", __name__, url_prefix="/students")

DUPLICATE = "Another account already uses that email address or student ID."


def _student_or_404(user_id):
    user = users_repo.get_user(user_id)
    if user is None or user["role"] != "student":
        abort(404)
    return user


@bp.route("/")
@roles_required("staff", "admin")
def index():
    page = parse_page(request.args.get("page"))
    q = (request.args.get("q") or "").strip()[:80]
    approval = request.args.get("approval", "")
    approval = approval if approval in APPROVAL_STATES else ""
    rows, total = users_repo.list_students(q=q or None, approval=approval or None,
                                           limit=PER_PAGE, offset=(page - 1) * PER_PAGE)
    args = {k: v for k, v in (("q", q), ("approval", approval)) if v}
    counts = {r["id"]: cases_repo.store().count({"student_user_id": r["id"]}) for r in rows}
    return render_template("people/index.html", students=rows, total=total, page=page,
                           pages=max(1, -(-total // PER_PAGE)), args=args, q=q, approval=approval,
                           APPROVAL_STATES=APPROVAL_STATES, case_counts=counts)


@bp.route("/new", methods=["GET", "POST"])
@roles_required("staff", "admin")
@security.rate_limit("admin_action", per_user=True)
def create():
    form, errors = {}, []
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("full_name", "email", "student_id", "course")}
        clean, errors = validators.validate_profile(request.form, "student")
        if not errors:
            try:
                uid = users_repo.create_user(
                    email=clean["email"], full_name=clean["full_name"], role="student",
                    password_hash=security.hash_password(secrets.token_urlsafe(24)),  # replaced just below
                    student_id=clean["student_id"], course=clean["course"], must_change_password=True)
            except sqlite3.IntegrityError:
                errors = [DUPLICATE]
            else:
                users_repo.set_approval(uid, "approved", "Created by " + g.user["role"], g.user["id"])
                audit.log("user.create", target_type="user", target_id=uid, detail="role=student")
                return credentials.temp_password_page(uid, clean["email"])
    return render_template("people/form.html", form=form, errors=errors, creating=True)


@bp.route("/<int:user_id>")
@roles_required("staff", "admin")
def detail(user_id):
    student = _student_or_404(user_id)
    audit.log("student.view", target_type="user", target_id=user_id)
    rows, total = cases_repo.list_cases(student_user_id=user_id, include_archived=True, limit=50,
                                        priority_first=False)
    cases = [{"id": c["id"], "title": decrypt_field(c["title_enc"]), "category": c["category"],
              "status": c["status"], "decision": c["decision"], "updated_at": c["updated_at"],
              "archived": c["is_archived"]} for c in rows]
    approver = users_repo.get_user(student["approved_by"]) if student["approved_by"] else None
    return render_template("people/detail.html", s=student, cases=cases, total_cases=total, approver=approver)


@bp.route("/<int:user_id>/edit", methods=["GET", "POST"])
@roles_required("staff", "admin")
@security.rate_limit("admin_action", per_user=True)
def edit(user_id):
    student = _student_or_404(user_id)
    form = {"full_name": student["full_name"], "email": student["email"],
            "student_id": student["student_id"] or "", "course": student["course"] or ""}
    errors = []
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in form}
        clean, errors = validators.validate_profile(request.form, "student")
        if not errors:
            changed = [k for k in ("full_name", "email", "student_id", "course")
                       if (clean[k] or "") != (student[k] or "")]
            try:
                users_repo.update_profile(user_id, full_name=clean["full_name"], email=clean["email"],
                                          student_id=clean["student_id"], course=clean["course"])
            except sqlite3.IntegrityError:
                errors = [DUPLICATE]
            else:
                audit.log("student.update", target_type="user", target_id=user_id,
                          detail="fields=" + (",".join(changed) or "none"))
                flash("Student details updated." if changed else "No changes were made.",
                      "success" if changed else "info")
                return redirect(url_for("people.detail", user_id=user_id))
    return render_template("people/form.html", form=form, errors=errors, creating=False, s=student)


@bp.route("/<int:user_id>/approval", methods=["POST"])
@roles_required("staff", "admin")
@security.rate_limit("admin_action", per_user=True)
def approval(user_id):
    student = _student_or_404(user_id)
    decision = request.form.get("decision")
    if decision not in ("approved", "rejected"):
        abort(400)
    note = ""
    if decision == "rejected":
        note, errors = validators.validate_reason(request.form.get("note"), "Reason for rejection")
        if errors:
            flash(errors[0], "error")
            return redirect(url_for("people.detail", user_id=user_id))
    users_repo.set_approval(user_id, decision, note or None, g.user["id"])
    audit.log("user.approve" if decision == "approved" else "user.reject", target_type="user", target_id=user_id,
              detail=f"{student['approval_status']} -> {decision}")
    flash(f"Registration {decision}.", "success")
    return redirect(url_for("people.detail", user_id=user_id) if request.form.get("back") == "detail"
                    else url_for("people.index", approval=request.form.get("filter") or None))


@bp.route("/<int:user_id>/active", methods=["POST"])
@roles_required("staff", "admin")
@security.rate_limit("admin_action", per_user=True)
def set_active(user_id):
    _student_or_404(user_id)
    active = request.form.get("active") == "1"
    users_repo.set_active(user_id, active)
    audit.log("user.activate" if active else "user.deactivate", target_type="user", target_id=user_id)
    flash("Account enabled." if active else "Account disabled and all sessions ended.", "success")
    return redirect(url_for("people.detail", user_id=user_id))


@bp.route("/<int:user_id>/reset-password", methods=["POST"])
@roles_required("staff", "admin")
@security.rate_limit("admin_action", per_user=True)
def reset_password(user_id):
    student = _student_or_404(user_id)
    audit.log("user.password_reset", target_type="user", target_id=user_id)
    return credentials.temp_password_page(user_id, student["email"])
