"""Operational commands: flask --app run <command>."""
import getpass

import click
from flask import current_app
from flask.cli import with_appcontext

from . import audit, cases_repo, security, users_repo, validators
from .db import init_db


@click.command("init-db")
@with_appcontext
def init_db_command():
    """Create the three databases if they do not exist."""
    init_db(current_app)
    click.echo("Databases ready.")


@click.command("create-admin")
@click.option("--email", prompt=True)
@click.option("--name", prompt="Full name")
@with_appcontext
def create_admin_command(email, name):
    """Create an administrator (password is prompted, never passed on the command line)."""
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Repeat password: "):
        raise click.ClickException("Passwords do not match.")
    errors = validators.validate_password_strength(password, email, name)
    if errors:
        raise click.ClickException(" ".join(errors))
    uid = users_repo.create_user(email=email, full_name=name, role="admin",
                                 password_hash=security.hash_password(password))
    audit.log("user.create", target_type="user", target_id=uid, detail="role=admin via CLI", actor=None)
    click.echo(f"Administrator created (id {uid}).")


@click.command("verify-audit")
@with_appcontext
def verify_audit_command():
    """Verify the audit hash chain."""
    ok, count, bad = audit.verify_chain()
    click.echo(f"OK: {count} entries verified." if ok else f"TAMPERING DETECTED at entry {bad}.")
    raise SystemExit(0 if ok else 1)


DEMO = [
    ("admin", "admin@example.test", "Alex Admin", None, None, "Demo-Admin-Pass-1!"),
    ("staff", "staff@example.test", "Sam Support", None, None, "Demo-Staff-Pass-1!"),
    ("staff", "staff2@example.test", "Robin Advisor", None, None, "Demo-Staff-Pass-2!"),
    ("student", "student@example.test", "Jamie Student", "S1000001", "BSc Computer Science", "Demo-Student-Pass-1!"),
    ("student", "student2@example.test", "Priya Patel", "S1000002", "BA Primary Education", "Demo-Student-Pass-2!"),
]


def seed_demo_data():
    """Create the DEMO users and sample cases (idempotent). Caller must hold an app context
    and must have checked that this is not production."""
    for role, email, name, sid, course, pw in DEMO:
        if users_repo.get_by_email(email):
            continue
        users_repo.create_user(email=email, full_name=name, role=role,
                               password_hash=security.hash_password(pw), student_id=sid, course=course)
    if users_repo.count_cases_for_demo():
        return
    s1 = users_repo.get_by_email("student@example.test")["id"]
    s2 = users_repo.get_by_email("student2@example.test")["id"]
    staff = users_repo.get_by_email("staff@example.test")["id"]
    samples = [
        (s1, "Academic", "Extension request for dissertation",
         "I have been unwell for two weeks and would like to discuss an extension to my dissertation deadline."),
        (s1, "Financial", "Hardship fund enquiry",
         "My maintenance loan has been delayed and I am struggling to cover rent. What support is available?"),
        (s2, "Disability", "Exam adjustments needed",
         "I have a recent dyslexia diagnosis and would like to arrange extra time and a separate room for exams."),
        (s2, "Accommodation", "Heating broken in halls",
         "The heating in my room has not worked for a week and maintenance has not responded to my reports."),
    ]
    for sid, cat, title, desc in samples:
        cid = cases_repo.create_case(sid, cat, security.encrypt_field(title), security.encrypt_field(desc))
        if cat == "Disability":
            cases_repo.set_assigned(cid, staff)
            cases_repo.set_status(cid, "In Progress")


def print_demo_accounts():
    click.echo("Demo accounts (DEMO ONLY - public passwords, never use in production):")
    for role, email, _n, _s, _c, pw in DEMO:
        click.echo(f"  {role:8} {email:24} {pw}")


@click.command("seed-demo")
@with_appcontext
def seed_demo_command():
    """Load DEMO users and cases with publicly known passwords. Refused in production."""
    if current_app.config["APP_ENV"] == "production":
        raise click.ClickException("Refusing to seed demo data in production.")
    seed_demo_data()
    click.echo("Demo data loaded.")
    print_demo_accounts()


def init_app(app):
    for cmd in (init_db_command, create_admin_command, verify_audit_command, seed_demo_command):
        app.cli.add_command(cmd)
