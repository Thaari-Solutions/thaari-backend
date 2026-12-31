from collections.abc import Callable
from uuid import UUID

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import ValidationError

from app.core.security import TokenError, decode_access_token
from app.repositories.user_repo import UserRecord, user_repo
from app.schemas.auth import TokenPayload, UserRole

# auto_error=False ensures missing tokens consistently return 401
bearer_scheme = HTTPBearer(auto_error=False)


def get_current_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> TokenPayload:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        raw_payload = decode_access_token(credentials.credentials)
        return TokenPayload(**raw_payload)
    except (TokenError, ValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc) if isinstance(exc, TokenError) else "Invalid token payload",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def get_current_user(
    token: TokenPayload = Depends(get_current_token),
) -> UserRecord:
    user = user_repo.get_by_id(token.sub)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user no longer exists",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_roles(*allowed_roles: UserRole) -> Callable[[TokenPayload], TokenPayload]:
    """Enforce role-based access control on protected routes."""

    def _check_role(
        token: TokenPayload = Depends(get_current_token),
    ) -> TokenPayload:
        if token.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action",
            )
        return token

    return _check_role


def verify_branch_access(
    token: TokenPayload,
    target_branch_id: UUID,
    target_shop_id: UUID | None = None,
) -> None:
    """Prevent cross-tenant and cross-branch access for branch-scoped staff."""
    if target_shop_id is not None and token.shop_id != target_shop_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied for this shop",
        )

    # Owners can access all branches in their own shop
    if token.role == UserRole.OWNER:
        return

    if (
        token.role in (UserRole.CASHIER, UserRole.MANAGER)
        and token.branch_id == target_branch_id
    ):
        return

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Access denied for this branch",
    )