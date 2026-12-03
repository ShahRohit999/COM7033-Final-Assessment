"""Unit tests: input validation (allow-lists, bounds, password policy)."""
from app.validators import (clean_text, validate_admin_user, validate_case,
                            validate_message, validate_password_strength,
                            validate_registration)

GOOD = {"full_name": "Jamie O'Neil-Smith", "email": "jamie@uni.ac.uk", "student_id": "s1000001",
        "course": "BSc Computing", "password": "Correct-Horse-Battery-9", "password_confirm": "Correct-Horse-Battery-9"}


def test_valid_registration_is_normalised():
    clean, errors = validate_registration(GOOD)
    assert errors == []
    assert clean["student_id"] == "S1000001"  # upper-cased
    assert clean["email"] == "jamie@uni.ac.uk"


def test_registration_rejects_bad_fields():
    for field, bad in [("email", "not-an-email"), ("student_id", "12"), ("student_id", "ab cd ef!"),
                       ("full_name", "<script>alert(1)</script>"), ("full_name", "R2D2"), ("course", "")]:
        _, errors = validate_registration({**GOOD, field: bad})
        assert errors, f"{field}={bad!r} should be rejected"


def test_registration_password_mismatch_and_domain():
    _, errors = validate_registration({**GOOD, "password_confirm": "different-Password-1"})
    assert any("do not match" in e for e in errors)
    _, errors = validate_registration(GOOD, allowed_domain="leedstrinity.ac.uk")
    assert any("leedstrinity.ac.uk" in e for e in errors)
    _, errors = validate_registration({**GOOD, "email": "jamie@leedstrinity.ac.uk"}, allowed_domain="leedstrinity.ac.uk")
    assert errors == []


def test_password_policy():
    assert validate_password_strength("Correct-Horse-Battery-9", "a@b.co", "Someone Else") == []
    assert validate_password_strength("short1!")  # too short
    assert validate_password_strength("password1234")  # common
    assert validate_password_strength("aaaaaaaaaaaaaaaa")  # repetitive
    assert validate_password_strength("jamie-is-great-123", "jamie@x.ac.uk", "")  # contains email name
    assert validate_password_strength("Smithfield-Rocks-77", "x@y.co", "Jamie Smith")  # contains name part
    assert validate_password_strength("x" * 200)  # too long


def test_clean_text_bounds_and_control_characters():
    assert clean_text("  hello  ", label="T", min_len=1, max_len=10)[1] is None
    assert clean_text("", label="T", min_len=1, max_len=10)[1]
    assert clean_text("x" * 11, label="T", min_len=1, max_len=10)[1]
    assert clean_text("bad\x00byte", label="T", min_len=1, max_len=20)[1]
    assert clean_text("line1\nline2", label="T", min_len=1, max_len=20)[1]  # single-line field
    assert clean_text("line1\nline2", label="T", min_len=1, max_len=20, multiline=True)[1] is None


def test_case_validation_uses_category_allow_list():
    ok, errors = validate_case({"category": "Wellbeing", "title": "A valid title", "description": "x" * 25})
    assert errors == [] and ok["category"] == "Wellbeing"
    for bad in ("", "Admin", "Academic'; DROP TABLE cases;--"):
        _, errors = validate_case({"category": bad, "title": "A valid title", "description": "x" * 25})
        assert errors
    _, errors = validate_case({"category": "Other", "title": "abc", "description": "short"})
    assert len(errors) == 2


def test_message_and_admin_user_validation():
    assert validate_message("   ")[1]
    assert validate_message("Thanks")[1] == []
    clean, errors = validate_admin_user({"full_name": "Sam Staff", "email": "sam@uni.ac.uk", "role": "staff"})
    assert errors == [] and clean["student_id"] is None
    _, errors = validate_admin_user({"full_name": "Sam Staff", "email": "sam@uni.ac.uk", "role": "superuser"})
    assert errors
    _, errors = validate_admin_user({"full_name": "Stu Dent", "email": "stu@uni.ac.uk", "role": "student"})
    assert errors  # student requires id + course
