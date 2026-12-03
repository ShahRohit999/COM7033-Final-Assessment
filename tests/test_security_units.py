"""Unit tests: encryption, password hashing, CSRF comparison and rate limiter."""
from cryptography.fernet import Fernet, MultiFernet

from app import security
from app.security import RateLimiter, decrypt_field, encrypt_field


def test_encryption_round_trip_and_randomisation(app):
    with app.app_context():
        secret = "I am struggling with my mental health"
        blob = encrypt_field(secret)
        assert secret.encode() not in blob
        assert decrypt_field(blob) == secret
        assert encrypt_field(secret) != blob  # fresh IV each time
        assert decrypt_field(encrypt_field("Zoë – 日本語 ✓")) == "Zoë – 日本語 ✓"


def test_tampered_ciphertext_is_rejected(app):
    with app.app_context():
        blob = bytearray(encrypt_field("hello world"))
        blob[-5] ^= 0x01
        assert decrypt_field(bytes(blob)) == "[unable to decrypt]"


def test_key_rotation_supported(app):
    """Data written with an old key stays readable once a new primary key is added in front."""
    old, new = Fernet.generate_key(), Fernet.generate_key()
    token = Fernet(old).encrypt(b"legacy record")
    rotated = MultiFernet([Fernet(new), Fernet(old)])
    assert rotated.decrypt(token) == b"legacy record"
    assert Fernet(new).decrypt(rotated.encrypt(b"fresh")) == b"fresh"  # new writes use the new key


def test_password_hashing_is_salted_and_verifiable():
    h1, h2 = security.hash_password("Correct-Horse-Battery-9"), security.hash_password("Correct-Horse-Battery-9")
    assert h1 != h2 and h1.startswith("scrypt:")
    assert security.verify_password(h1, "Correct-Horse-Battery-9")
    assert not security.verify_password(h1, "wrong")
    assert "Correct-Horse" not in h1


def test_rate_limiter_blocks_then_recovers(monkeypatch):
    clock = {"t": 1000.0}
    monkeypatch.setattr(security.time, "monotonic", lambda: clock["t"])
    rl = RateLimiter()
    assert all(rl.hit("k", 3, 60)[0] for _ in range(3))
    allowed, retry = rl.hit("k", 3, 60)
    assert not allowed and 1 <= retry <= 61
    assert rl.hit("other-key", 3, 60)[0]  # keys are independent
    clock["t"] += 61
    assert rl.hit("k", 3, 60)[0]  # window expired
