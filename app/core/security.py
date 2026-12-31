from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID
import re

import bcrypt
import jwt

from app.core.config import settings


class TokenError(Exception):
    """Raised when a JWT is missing, invalid, or expired."""


def validate_password_strength(password: str) -> list[str]:
    """Return unmet password rules so the API can report exact feedback."""
    missing: list[str] = []

    if len(password) < 8:
        missing.append("At least 8 characters")
    if not re.search(r"[A-Z]", password):
        missing.append("At least one uppercase letter")
    if not re.search(r"[a-z]", password):
        missing.append("At least one lowercase letter")
    if not re.search(r"\d", password):
        missing.append("At least one number")
    if not re.search(r"[^A-Za-z0-9]", password):
        missing.append("At least one special character")

    return missing


def hash_password(plain_password: str) -> str:
    # Generate a unique random salt per password using bcrypt
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except ValueError:
        # Handle malformed hash strings safely instead of crashing login
        return False


def _get_jwt_secret() -> str:
    # Fail fast if JWT_SECRET is missing so we never sign tokens with an empty key
    if not settings.jwt_secret:
        raise RuntimeError("JWT_SECRET is not configured in environment.")
    return settings.jwt_secret


def create_access_token(
    user_id: UUID,
    role: str,
    shop_id: UUID,
    branch_id: UUID | None = None,
    expires_minutes: int | None = None,
) -> str:
    now = datetime.now(timezone.utc)
    expire_delta = timedelta(
        minutes=expires_minutes
        if expires_minutes is not None
        else settings.access_token_expire_minutes
    )

    # Include tenant (shop_id) and branch_id claims for RBAC and multi-branch isolation
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "role": role,
        "shop_id": str(shop_id),
        "branch_id": str(branch_id) if branch_id else None,
        "iat": int(now.timestamp()),
        "exp": int((now + expire_delta).timestamp()),
    }

    return jwt.encode(
        payload,
        _get_jwt_secret(),
        algorithm=settings.jwt_algorithm,
    )


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(
            token,
            _get_jwt_secret(),
            algorithms=[settings.jwt_algorithm],
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("Token has expired") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenError("Invalid authentication token") from exc