from uuid import uuid4
import pytest

from app.core.config import settings
from app.core.security import (
    TokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
)


def test_validate_password_strength_reports_missing_rules():
    missing = validate_password_strength("abc")
    assert len(missing) == 4
    assert "At least 8 characters" in missing
    assert "At least one uppercase letter" in missing
    assert "At least one number" in missing
    assert "At least one special character" in missing


def test_validate_password_strength_accepts_strong_password():
    assert validate_password_strength("Thaari@2026") == []


def test_bcrypt_hash_and_verify():
    hashed = hash_password("Thaari@2026")
    assert hashed != "Thaari@2026"
    assert hashed.startswith("$2b$")
    assert verify_password("Thaari@2026", hashed) is True
    assert verify_password("WrongPass@1", hashed) is False


def test_jwt_create_and_decode(monkeypatch):
    # Override JWT_SECRET in memory so tests do not depend on a local .env file
    monkeypatch.setattr(settings, "jwt_secret", "test-secret-key-at-least-32-bytes!!")
    user_id = uuid4()
    shop_id = uuid4()
    branch_id = uuid4()

    token = create_access_token(
        user_id=user_id,
        role="CASHIER",
        shop_id=shop_id,
        branch_id=branch_id,
    )
    payload = decode_access_token(token)

    assert payload["sub"] == str(user_id)
    assert payload["role"] == "CASHIER"
    assert payload["shop_id"] == str(shop_id)
    assert payload["branch_id"] == str(branch_id)


def test_jwt_expired_token_raises_error(monkeypatch):
    monkeypatch.setattr(settings, "jwt_secret", "test-secret-key-at-least-32-bytes!!")
    # Negative expiry creates an already-expired token
    token = create_access_token(
        user_id=uuid4(),
        role="CUSTOMER",
        shop_id=uuid4(),
        expires_minutes=-1,
    )

    with pytest.raises(TokenError, match="expired"):
        decode_access_token(token)


def test_jwt_tampered_token_raises_error(monkeypatch):
    monkeypatch.setattr(settings, "jwt_secret", "test-secret-key-at-least-32-bytes!!")
    token = create_access_token(
        user_id=uuid4(),
        role="MANAGER",
        shop_id=uuid4(),
    )

    with pytest.raises(TokenError):
        decode_access_token(token + "tampered")