"""Support case routes: create, list, view, update, reply, notes, archive, withdraw."""
from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   request, url_for)

from . import audit, cases_repo, policy, security, users_repo, validators
from .constants import CATEGORIES, DECISIONS, PER_PAGE, PRIORITIES, STATUSES
from .security import decrypt_field, encrypt_field, login_required, roles_required
from .utils import parse_page

bp = Blueprint("cases", __name__, url_prefix="/cases")


def _load_case(case_id):
    """Fetch a case the current user may see; otherwise 404 (not 403) so case ids cannot be enumerated."""
    case = cases_repo.get_case(case_id)
    if case is None or not policy.can_view_case(g.user, case):
        if case is not None:
            audit.log("access.denied", "denied", target_type="case", target_id=case_id, detail="view not permitted")
        abort(404)
    return case


def _deny(case_id, detail):
    audit.log("access.denied", "denied", target_type="case", target_id=case_id, detail=detail)
    abort(403)


# --------------------------------------------------------------------------- list
@bp.route("/")
@login_required
def index():
    role = g.user["role"]
    page = parse_page(request.args.get("page"))
    args = {}
    kwargs = {"limit": PER_PAGE, "offset": (page - 1) * PER_PAGE}
    if role == "student":
        kwargs.update(student_user_id=g.user["id"], include_archived=True)
    else:
        status, category = request.args.get("status", ""), request.args.get("category", "")
        assigned = request.args.get("assigned", "")
        if status in STATUSES:
            kwargs["status"] = args["status"] = status
        if category in CATEGORIES:
            kwargs["category"] = args["category"] = category
        if assigned == "me":
            kwargs["assigned_staff_id"] = g.user["id"]
            args["assigned"] = "me"
        elif assigned == "unassigned":
            kwargs["unassigned"] = True
            args["assigned"] = "unassigned"
        decision = request.args.get("decision", "")
        if decision in DECISIONS:
            kwargs["decision"] = args["decision"] = decision
        if request.args.get("archived") == "1":
            kwargs["include_archived"] = True
            args["archived"] = "1"
        kwargs["priority_first"] = True
    rows, total = cases_repo.list_cases(**kwargs)
    names = users_repo.get_names([r["student_user_id"] for r in rows] + [r["assigned_staff_id"] for r in rows])
    items = [{
        "id": r["id"], "category": r["category"], "status": r["status"], "priority": r["priority"],
        "updated_at": r["updated_at"], "archived": bool(r["is_archived"]), "decision": r["decision"],
        "title": decrypt_field(r["title_enc"]) if policy.can_read_content(g.user, r) else None,
        "student": names.get(r["student_user_id"]),
        "assigned": names.get(r["assigned_staff_id"]),
    } for r in rows]
    pages = max(1, -(-total // PER_PAGE))
    return render_template("cases/list.html", items=items, total=total, page=page, pages=pages, args=args)


# --------------------------------------------------------------------------- create / edit
@bp.route("/new", methods=["GET", "POST"])
@roles_required("student")
@security.rate_limit("write", per_user=True)
def new():
    form, errors = {}, []
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("category", "title", "description")}
        clean, errors = validators.validate_case(request.form)
        if not errors:
            case_id = cases_repo.create_case(g.user["id"], clean["category"], encrypt_field(clean["title"]),
                                             encrypt_field(clean["description"]))
            audit.log("case.create", target_type="case", target_id=case_id, detail=f"category={clean['category']}")
            flash("Your support request has been submitted.", "success")
            return redirect(url_for("cases.view", case_id=case_id))
    return render_template("cases/form.html", form=form, errors=errors, editing=False)


@bp.route("/<int:case_id>/edit", methods=["GET", "POST"])
@roles_required("student")
@security.rate_limit("write", per_user=True)
def edit(case_id):
    case = _load_case(case_id)
    if not policy.can_edit_request(g.user, case):
        flash("This request can no longer be edited because staff have started working on it. "
              "Please add a reply instead.", "error")
        return redirect(url_for("cases.view", case_id=case_id))
    errors = []
    form = {"category": case["category"], "title": decrypt_field(case["title_enc"]),
            "description": decrypt_field(case["description_enc"])}
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("category", "title", "description")}
        clean, errors = validators.validate_case(request.form)
        if not errors:
            cases_repo.update_student_fields(case_id, clean["category"], encrypt_field(clean["title"]),
                                             encrypt_field(clean["description"]))
            audit.log("case.update", target_type="case", target_id=case_id, detail="fields=category,title,description")
            flash("Request updated.", "success")
            return redirect(url_for("cases.view", case_id=case_id))
    return render_template("cases/form.html", form=form, errors=errors, editing=True, case_id=case_id)


@bp.route("/<int:case_id>/withdraw", methods=["POST"])
@roles_required("student")
def withdraw(case_id):
    case = _load_case(case_id)
    if not policy.can_withdraw(g.user, case):
        flash("This request cannot be withdrawn.", "error")
    else:
        cases_repo.set_status(case_id, "Closed")
        audit.log("case.withdraw", target_type="case", target_id=case_id)
        flash("Your request has been withdrawn and closed.", "success")
    return redirect(url_for("cases.view", case_id=case_id))


# --------------------------------------------------------------------------- view
@bp.route("/<int:case_id>")
@login_required
def view(case_id):
    case = _load_case(case_id)
    role = g.user["role"]
    show_content = policy.can_read_content(g.user, case)
    audit.log("case.view", target_type="case", target_id=case_id, detail="content" if show_content else "metadata")

    ctx = {
        "case": case, "show_content": show_content, "show_notes": policy.is_staff_like(g.user),
        "can_staff_edit": policy.can_staff_edit(g.user, case), "can_decide": policy.can_decide(g.user, case),
        "decision_reason": None, "decided_by": None,
        "student": users_repo.get_user(case["student_user_id"]),
        "assigned": users_repo.get_user(case["assigned_staff_id"]),
        "can_edit": policy.can_edit_request(g.user, case), "can_withdraw": policy.can_withdraw(g.user, case),
        "can_reply": policy.can_reply(g.user, case),
        "staff_list": users_repo.list_active_staff() if role in ("staff", "admin") else [],
        "title": None, "description": None, "messages": [], "notes": [],
    }
    if show_content:
        ctx["title"] = decrypt_field(case["title_enc"])
        ctx["description"] = decrypt_field(case["description_enc"])
        msgs = cases_repo.list_messages(case_id)
        names = users_repo.get_names([m["author_id"] for m in msgs])
        ctx["messages"] = [{"body": decrypt_field(m["body_enc"]), "role": m["author_role"],
                            "created_at": m["created_at"],
                            "author": names[m["author_id"]]["full_name"] if m["author_id"] in names else "Unknown"}
                           for m in msgs]
    if case["decision"] != "Pending":
        if case.get("decision_reason_enc"):
            ctx["decision_reason"] = decrypt_field(case["decision_reason_enc"])
        ctx["decided_by"] = users_repo.get_user(case["decided_by"])
    if policy.is_staff_like(g.user):
        notes = cases_repo.list_notes(case_id)
        names = users_repo.get_names([n["author_id"] for n in notes])
        ctx["notes"] = [{"body": decrypt_field(n["note_enc"]), "created_at": n["created_at"],
                         "author": names[n["author_id"]]["full_name"] if n["author_id"] in names else "Unknown"}
                        for n in notes]
    return render_template("cases/view.html", **ctx)


# --------------------------------------------------------------------------- reply / note
@bp.route("/<int:case_id>/reply", methods=["POST"])
@login_required
@security.rate_limit("write", per_user=True)
def reply(case_id):
    case = _load_case(case_id)
    if not policy.can_reply(g.user, case):
        _deny(case_id, "reply not permitted")
    body, errors = validators.validate_message(request.form.get("body"), "Reply")
    if errors:
        flash(errors[0], "error")
        return redirect(url_for("cases.view", case_id=case_id))
    cases_repo.add_message(case_id, g.user["id"], g.user["role"], encrypt_field(body))
    audit.log("case.reply", target_type="case", target_id=case_id)
    # Workflow automation keeps status truthful without extra clicks.
    if g.user["role"] == "student" and case["status"] == "Awaiting Student":
        cases_repo.set_status(case_id, "In Progress")
    if policy.is_staff_like(g.user) and case["status"] == "New":
        cases_repo.set_status(case_id, "In Progress")
        if case["assigned_staff_id"] is None and g.user["role"] == "staff":
            cases_repo.set_assigned(case_id, g.user["id"])
            audit.log("case.assign", target_type="case", target_id=case_id, detail="auto-assigned on first reply")
    flash("Reply sent.", "success")
    return redirect(url_for("cases.view", case_id=case_id))


@bp.route("/<int:case_id>/note", methods=["POST"])
@roles_required("staff", "admin")
@security.rate_limit("write", per_user=True)
def add_note(case_id):
    case = _load_case(case_id)
    if case["is_archived"]:
        flash("Restore the case before adding notes.", "error")
        return redirect(url_for("cases.view", case_id=case_id))
    note, errors = validators.validate_message(request.form.get("note"), "Note")
    if errors:
        flash(errors[0], "error")
    else:
        cases_repo.add_note(case_id, g.user["id"], encrypt_field(note))
        audit.log("case.note_add", target_type="case", target_id=case_id)
        flash("Internal note added.", "success")
    return redirect(url_for("cases.view", case_id=case_id))


# --------------------------------------------------------------------------- staff / admin management
@bp.route("/<int:case_id>/manage", methods=["POST"])
@roles_required("staff", "admin")
def manage(case_id):
    case = _load_case(case_id)
    if case["is_archived"]:
        flash("Restore the case before changing it.", "error")
        return redirect(url_for("cases.view", case_id=case_id))

    changes = []
    status, priority = request.form.get("status"), request.form.get("priority")
    if status not in STATUSES or priority not in PRIORITIES:
        abort(400)
    if status != case["status"]:
        cases_repo.set_status(case_id, status)
        changes.append(("case.status_change", f"{case['status']} -> {status}"))
    if priority != case["priority"]:
        cases_repo.set_priority(case_id, priority)
        changes.append(("case.priority_change", f"{case['priority']} -> {priority}"))

    raw = request.form.get("assigned_staff_id", "")
    if raw == "":
        new_assignee = None
    else:
        try:
            new_assignee = int(raw)
        except ValueError:
            abort(400)
        if new_assignee not in {s["id"] for s in users_repo.list_active_staff()}:
            abort(400)
    if new_assignee != case["assigned_staff_id"]:
        cases_repo.set_assigned(case_id, new_assignee)
        changes.append(("case.assign", f"staff {case['assigned_staff_id']} -> {new_assignee}"))

    for action, detail in changes:
        audit.log(action, target_type="case", target_id=case_id, detail=detail)
    flash("Case updated." if changes else "No changes were made.", "success" if changes else "info")
    return redirect(url_for("cases.view", case_id=case_id))


@bp.route("/<int:case_id>/archive", methods=["POST"])
@roles_required("staff", "admin")
def archive(case_id):
    case = _load_case(case_id)
    restore = request.form.get("action") == "restore"
    if restore:
        cases_repo.set_archived(case_id, False)
        audit.log("case.restore", target_type="case", target_id=case_id)
        flash("Case restored.", "success")
    elif case["status"] != "Closed":
        flash("Only closed cases can be archived.", "error")
    else:
        cases_repo.set_archived(case_id, True)
        audit.log("case.archive", target_type="case", target_id=case_id)
        flash("Case archived.", "success")
    return redirect(url_for("cases.view", case_id=case_id))


# --------------------------------------------------------------------------- staff/admin: correct request details
@bp.route("/<int:case_id>/staff-edit", methods=["GET", "POST"])
@roles_required("staff", "admin")
@security.rate_limit("write", per_user=True)
def staff_edit(case_id):
    """Staff/admin correct a student's request. The student is told on the case timeline; the audit log records
    which fields changed (never their content)."""
    case = _load_case(case_id)
    if not policy.can_staff_edit(g.user, case):
        flash("Restore the case before editing it.", "error")
        return redirect(url_for("cases.view", case_id=case_id))
    old = {"category": case["category"], "title": decrypt_field(case["title_enc"]),
           "description": decrypt_field(case["description_enc"])}
    form, errors = dict(old), []
    if request.method == "POST":
        form = {k: request.form.get(k, "") for k in ("category", "title", "description")}
        clean, errors = validators.validate_case(request.form)
        if not errors:
            changed = [k for k in ("category", "title", "description") if clean[k] != old[k]]
            if changed:
                cases_repo.update_student_fields(case_id, clean["category"], encrypt_field(clean["title"]),
                                                 encrypt_field(clean["description"]))
                cases_repo.add_message(case_id, g.user["id"], g.user["role"], encrypt_field(
                    "Student Support updated the details of this request (" + ", ".join(changed) + ")."))
                audit.log("case.staff_edit", target_type="case", target_id=case_id, detail="fields=" + ",".join(changed))
                flash("Request details updated and the student has been notified on the timeline.", "success")
            else:
                flash("No changes were made.", "info")
            return redirect(url_for("cases.view", case_id=case_id))
    return render_template("cases/form.html", form=form, errors=errors, editing=True, case_id=case_id, staff_edit=True)


# --------------------------------------------------------------------------- staff/admin: approve / reject
@bp.route("/<int:case_id>/decision", methods=["POST"])
@roles_required("staff", "admin")
@security.rate_limit("write", per_user=True)
def decide(case_id):
    """Approve or reject a request (with a reason the student can see), or reopen the decision."""
    case = _load_case(case_id)
    if not policy.can_decide(g.user, case):
        flash("Restore the case before deciding it.", "error")
        return redirect(url_for("cases.view", case_id=case_id))
    decision = request.form.get("decision")
    if decision not in DECISIONS:
        abort(400)
    reason_enc = None
    if decision != "Pending":
        reason, errors = validators.validate_reason(request.form.get("reason"), "Reason for the decision")
        if errors:
            flash(errors[0], "error")
            return redirect(url_for("cases.view", case_id=case_id))
        reason_enc = encrypt_field(reason)
    old = case["decision"]
    cases_repo.set_decision(case_id, decision, reason_enc, g.user["id"])
    # Keep the workflow status consistent with the decision.
    if decision == "Approved" and case["status"] == "New":
        cases_repo.set_status(case_id, "In Progress")
    elif decision == "Rejected" and case["status"] != "Closed":
        cases_repo.set_status(case_id, "Closed")
    audit.log("case.decision", target_type="case", target_id=case_id, detail=f"{old} -> {decision}")
    flash(f"Request marked {decision.lower()}.", "success")
    return redirect(url_for("cases.view", case_id=case_id))
