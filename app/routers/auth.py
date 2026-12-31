from fastapi import APIRouter, Depends, HTTPException, status

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.security import (
    create_access_token,
    hash_password,
    validate_password_strength,
    verify_password,
)
from app.repositories.user_repo import UserRecord, user_repo
from app.schemas.auth import (
    AuthTokenResponse,
    LoginRequest,
    RegisterRequest,
    UserResponse,
    UserRole,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


def _build_auth_response(user: UserRecord) -> AuthTokenResponse:
    token = create_access_token(
        user_id=user.user_id,
        role=user.role.value,
        shop_id=user.shop_id,
        branch_id=user.branch_id,
    )
    return AuthTokenResponse(
        access_token=token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=UserResponse.model_validate(user),
    )


@router.post(
    "/register",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_201_CREATED,
)
def register_customer(payload: RegisterRequest) -> AuthTokenResponse:
    # Check duplicate email or phone before creating the account
    if user_repo.get_by_email(payload.email) or user_repo.get_by_phone(payload.phone):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email or phone already exists",
        )

    missing_rules = validate_password_strength(payload.password)
    if missing_rules:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={
                "message": "Password does not meet security requirements",
                "missing_rules": missing_rules,
            },
        )

    referred_by_id = None
    if payload.referral_code:
        referrer = user_repo.get_by_referral_code(payload.referral_code)
        if referrer is not None:
            referred_by_id = referrer.user_id

    # Public signup always assigns CUSTOMER role regardless of client input
    user = user_repo.create_user(
        full_name=payload.full_name,
        phone=payload.phone,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=UserRole.CUSTOMER,
        shop_id=payload.shop_id,
        referred_by_id=referred_by_id,
    )
    return _build_auth_response(user)


@router.post("/login", response_model=AuthTokenResponse)
def login(payload: LoginRequest) -> AuthTokenResponse:
    user = user_repo.get_by_identifier(payload.identifier)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    if user_repo.is_locked(user):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Account temporarily locked due to failed login attempts. Try again in 15 minutes.",
        )

    if not verify_password(payload.password, user.password_hash):
        just_locked = user_repo.record_failed_login(user)
        if just_locked:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Account temporarily locked due to failed login attempts. Try again in 15 minutes.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    user_repo.reset_login_attempts(user)
    return _build_auth_response(user)


@router.get("/me", response_model=UserResponse)
def get_me(current_user: UserRecord = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)