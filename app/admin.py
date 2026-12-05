"""Administrator routes: user management, audit review, permanent case deletion."""
import secrets
import sqlite3

from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   request, url_for)

from . import audit, cases_repo, credentials, security, users_repo, validators
from .constants import PER_PAGE, ROLES
from .security import roles_required
from .utils import parse_page

bp = Blueprint("admin", __name__, url_prefix="/admin")


_temp_password_page = credentials.temp_password_page


@bp.route("/users")
@roles_required("admin")
def users():
    page = parse_page(request.args.get("page"))
    role = request.args.get("role", "")
    role = role if role in ROLES else None
    q = (request.args.get("q") or "").strip()[:80]
    rows, total = users_repo.list_users(role=role, q=q or None, limit=PER_PAGE, offset=(page - 1) * PER_PAGE)
    workload = {r["id"]: cases_repo.count_open_for_staff(r["id"]) for r in rows if r["role"] == "staff"}
    args = {k: v for k, v in (("role", role), ("q", q)) if v}
    return render_template("admin/users.html", users=rows, total=total, page=page,
                           pages=max(1, -(-total // PER_PAGE)), args=args, q=q, workload=workload)


@bp.route("/users/new", methods=["GET", "POST"])
@roles_required("admin")
@security.rate_limit("admin_action", per_user=True)
def create_user():
    form, errors = {}, []
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("full_name", "email", "role", "student_id", "course")}
        clean, errors = validators.validate_admin_user(request.form)
        if not errors:
            try:
                uid = users_repo.create_user(
                    email=clean["email"], full_name=clean["full_name"], role=clean["role"],
                    password_hash=security.hash_password(secrets.token_urlsafe(24)),  # replaced just below
                    student_id=clean["student_id"], course=clean["course"], must_change_password=True)
            except sqlite3.IntegrityError:
                errors = ["A user with that email or student ID already exists."]
            else:
                audit.log("user.create", target_type="user", target_id=uid, detail=f"role={clean['role']}")
                return _temp_password_page(uid, clean["email"])
    return render_template("admin/user_form.html", form=form, errors=errors)


@bp.route("/users/<int:user_id>")
@roles_required("admin")
def user_detail(user_id):
    user = users_repo.get_user(user_id) or abort(404)
    open_cases = cases_repo.count_open_for_staff(user_id) if user["role"] == "staff" else None
    return render_template("admin/user_detail.html", u=user, open_cases=open_cases)


@bp.route("/users/<int:user_id>/edit", methods=["GET", "POST"])
@roles_required("admin")
@security.rate_limit("admin_action", per_user=True)
def edit_user(user_id):
    """Administrators control all staff/admin details (and any student's)."""
    user = users_repo.get_user(user_id) or abort(404)
    form = {"full_name": user["full_name"], "email": user["email"],
            "student_id": user["student_id"] or "", "course": user["course"] or ""}
    errors = []
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in form}
        clean, errors = validators.validate_profile(request.form, user["role"])
        if not errors:
            changed = [k for k in ("full_name", "email", "student_id", "course")
                       if (clean[k] or "") != (user[k] or "")]
            try:
                users_repo.update_profile(user_id, full_name=clean["full_name"], email=clean["email"],
                                          student_id=clean["student_id"], course=clean["course"])
            except sqlite3.IntegrityError:
                errors = ["Another account already uses that email address or student ID."]
            else:
                audit.log("user.update", target_type="user", target_id=user_id,
                          detail="fields=" + (",".join(changed) or "none"))
                flash("Details updated." if changed else "No changes were made.", "success" if changed else "info")
                return redirect(url_for("admin.user_detail", user_id=user_id))
    return render_template("admin/user_edit.html", form=form, errors=errors, u=user)


def _guard_self_and_last_admin(target):
    """Prevent an admin locking themselves (or the whole system) out."""
    if target["id"] == g.user["id"]:
        flash("You cannot change your own role or status.", "error")
        return True
    return False


@bp.route("/users/<int:user_id>/active", methods=["POST"])
@roles_required("admin")
@security.rate_limit("admin_action", per_user=True)
def set_active(user_id):
    target = users_repo.get_user(user_id) or abort(404)
    if not _guard_self_and_last_admin(target):
        active = request.form.get("active") == "1"
        users_repo.set_active(user_id, active)
        audit.log("user.activate" if active else "user.deactivate", target_type="user", target_id=user_id)
        flash("Account enabled." if active else "Account disabled and all sessions ended.", "success")
    return redirect(url_for("admin.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/role", methods=["POST"])
@roles_required("admin")
@security.rate_limit("admin_action", per_user=True)
def set_role(user_id):
    target = users_repo.get_user(user_id) or abort(404)
    role = request.form.get("role")
    if role not in ROLES:
        abort(400)
    if not _guard_self_and_last_admin(target):
        users_repo.set_role(user_id, role)
        audit.log("user.role_change", target_type="user", target_id=user_id, detail=f"{target['role']} -> {role}")
        flash("Role updated; the user must sign in again.", "success")
    return redirect(url_for("admin.user_detail", user_id=user_id))


@bp.route("/users/<int:user_id>/reset-password", methods=["POST"])
@roles_required("admin")
@security.rate_limit("admin_action", per_user=True)
def reset_password(user_id):
    target = users_repo.get_user(user_id) or abort(404)
    audit.log("user.password_reset", target_type="user", target_id=user_id)
    return _temp_password_page(user_id, target["email"])


@bp.route("/audit")
@roles_required("admin")
def audit_log():
    page = parse_page(request.args.get("page"))
    action = request.args.get("action", "")
    outcome = request.args.get("outcome", "")
    actions = audit.distinct_actions()
    action = action if action in actions else ""
    outcome = outcome if outcome in ("success", "failure", "denied") else ""
    rows, total = audit.list_entries(action=action or None, outcome=outcome or None,
                                     limit=25, offset=(page - 1) * 25)
    args = {k: v for k, v in (("action", action), ("outcome", outcome)) if v}
    return render_template("admin/audit.html", rows=rows, total=total, page=page, pages=max(1, -(-total // 25)),
                           args=args, actions=actions, action=action, outcome=outcome)


@bp.route("/audit/verify")
@roles_required("admin")
def audit_verify():
    ok, count, bad = audit.verify_chain()
    audit.log("audit.verify", "success" if ok else "failure", detail=f"entries={count} first_bad={bad}")
    if ok:
        flash(f"Audit chain verified: {count} entries, no tampering detected.", "success")
    else:
        flash(f"AUDIT INTEGRITY FAILURE: entry #{bad} does not match its hash chain.", "error")
    return redirect(url_for("admin.audit_log"))


@bp.route("/cases/<int:case_id>/purge", methods=["POST"])
@roles_required("admin")
@security.rate_limit("admin_action", per_user=True)
def purge_case(case_id):
    """Irreversible deletion of an *archived* case, protected by typed confirmation + password re-entry."""
    case = cases_repo.get_case(case_id) or abort(404)
    back = redirect(url_for("cases.view", case_id=case_id))
    if not case["is_archived"]:
        flash("Only archived cases can be permanently deleted.", "error")
        return back
    password = request.form.get("password", "")[:200]
    if request.form.get("confirm") != "DELETE" or not security.verify_password(g.user["password_hash"], password):
        audit.log("case.purge", "denied", target_type="case", target_id=case_id, detail="confirmation failed")
        flash("Confirmation failed: type DELETE and re-enter your password.", "error")
        return back
    cases_repo.purge_case(case_id)
    audit.log("case.purge", target_type="case", target_id=case_id, detail="permanent deletion")
    flash(f"Case SR-{case_id:06d} was permanently deleted.", "success")
    return redirect(url_for("cases.index"))
