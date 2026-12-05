"""Landing page and role-specific dashboards."""
from flask import Blueprint, g, redirect, render_template, url_for

from . import audit, cases_repo, users_repo
from .security import decrypt_field, login_required

bp = Blueprint("main", __name__)


@bp.route("/")
def index():
    if g.user:
        return redirect(url_for("main.dashboard"))
    return render_template("index.html")


@bp.route("/dashboard")
@login_required
def dashboard():
    user, role, ctx = g.user, g.user["role"], {}
    if role == "student":
        ctx["counts"] = cases_repo.status_counts(student_user_id=user["id"])
        rows, _ = cases_repo.list_cases(student_user_id=user["id"], include_archived=True, limit=5)
        ctx["recent"] = [{"id": r["id"], "title": decrypt_field(r["title_enc"]), "status": r["status"],
                          "updated_at": r["updated_at"]} for r in rows]
    elif role == "staff":
        ctx["counts"] = cases_repo.status_counts()
        ctx["mine"] = cases_repo.status_counts(assigned_staff_id=user["id"])
        ctx["unassigned"] = cases_repo.count_unassigned_open()
        ctx["pending_decisions"] = cases_repo.count_pending_decisions()
    else:
        ctx["counts"] = cases_repo.status_counts()
        ctx["users"] = users_repo.count_by_role()
        ctx["unassigned"] = cases_repo.count_unassigned_open()
        ctx["pending_decisions"] = cases_repo.count_pending_decisions()
        ctx["storage"] = {"cases": cases_repo.store().label, "kind": cases_repo.store().kind}
        ok, checked, _bad = audit.verify_chain()
        ctx["audit_ok"], ctx["audit_count"] = ok, checked
    return render_template("dashboard.html", **ctx)
