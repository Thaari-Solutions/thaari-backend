from enum import Enum
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class UserRole(str, Enum):
    CUSTOMER = "CUSTOMER"
    CASHIER = "CASHIER"
    MANAGER = "MANAGER"
    OWNER = "OWNER"


class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=120)
    phone: str = Field(..., min_length=9, max_length=20)
    email: EmailStr
    password: str = Field(..., min_length=1)
    # Defaults to the demo shop until multi-tenant onboarding is wired
    shop_id: UUID | None = None
    referral_code: str | None = Field(default=None, max_length=32)

    @field_validator("full_name", "phone", mode="before")
    @classmethod
    def strip_required_text(cls, value: str) -> str:
        return value.strip() if isinstance(value, str) else value

    @field_validator("referral_code", mode="before")
    @classmethod
    def clean_referral_code(cls, value: str | None) -> str | None:
        if isinstance(value, str):
            cleaned = value.strip().upper()
            return cleaned or None
        return value


class LoginRequest(BaseModel):
    # Accepts either an email address or a mobile number
    identifier: str = Field(..., min_length=3, max_length=150)
    password: str = Field(..., min_length=1)

    @field_validator("identifier", mode="before")
    @classmethod
    def strip_identifier(cls, value: str) -> str:
        return value.strip() if isinstance(value, str) else value


class UserResponse(BaseModel):
    # Lets Pydantic read directly from SQLAlchemy models once US20 is merged
    model_config = ConfigDict(from_attributes=True)

    user_id: UUID
    shop_id: UUID
    branch_id: UUID | None = None
    full_name: str
    phone: str
    email: EmailStr
    role: UserRole
    referral_code: str
    points_balance: int = 0
    height_cm: float | None = None
    weight_kg: float | None = None


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class TokenPayload(BaseModel):
    sub: UUID
    role: UserRole
    shop_id: UUID
    branch_id: UUID | None = None
    iat: int
    exp: int