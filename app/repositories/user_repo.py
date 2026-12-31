from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import secrets
from uuid import UUID, uuid4

from app.schemas.auth import UserRole

# Demo tenant/branch UUIDs for Jenitas until US20 database seeding is merged
DEFAULT_SHOP_ID = UUID("11111111-1111-1111-1111-111111111111")
KOTTE_BRANCH_ID = UUID("22222222-2222-2222-2222-222222222222")
BANDARAWELA_BRANCH_ID = UUID("33333333-3333-3333-3333-333333333333")

MAX_FAILED_LOGIN_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


@dataclass
class UserRecord:
    user_id: UUID
    shop_id: UUID
    branch_id: UUID | None
    full_name: str
    phone: str
    email: str
    password_hash: str
    role: UserRole
    referral_code: str
    referred_by_id: UUID | None = None
    points_balance: int = 0
    height_cm: float | None = None
    weight_kg: float | None = None
    failed_login_attempts: int = 0
    locked_until: datetime | None = None


class InMemoryUserRepository:
    """Temporary in-memory store until PostgreSQL (US20) is connected."""

    def __init__(self) -> None:
        self._users: dict[UUID, UserRecord] = {}

    def clear(self) -> None:
        # Helps pytest reset state between tests
        self._users.clear()

    def _generate_referral_code(self) -> str:
        existing_codes = {u.referral_code for u in self._users.values()}
        while True:
            code = f"TH-{secrets.token_hex(3).upper()}"
            if code not in existing_codes:
                return code

    def get_by_id(self, user_id: UUID) -> UserRecord | None:
        return self._users.get(user_id)

    def get_by_email(self, email: str) -> UserRecord | None:
        normalized = email.strip().lower()
        for user in self._users.values():
            if user.email == normalized:
                return user
        return None

    def get_by_phone(self, phone: str) -> UserRecord | None:
        normalized = phone.strip()
        for user in self._users.values():
            if user.phone == normalized:
                return user
        return None

    def get_by_identifier(self, identifier: str) -> UserRecord | None:
        # Allows login with either email or phone number
        return self.get_by_email(identifier) or self.get_by_phone(identifier)

    def get_by_referral_code(self, code: str) -> UserRecord | None:
        normalized = code.strip().upper()
        for user in self._users.values():
            if user.referral_code == normalized:
                return user
        return None

    def create_user(
        self,
        *,
        full_name: str,
        phone: str,
        email: str,
        password_hash: str,
        role: UserRole = UserRole.CUSTOMER,
        shop_id: UUID | None = None,
        branch_id: UUID | None = None,
        referred_by_id: UUID | None = None,
    ) -> UserRecord:
        record = UserRecord(
            user_id=uuid4(),
            shop_id=shop_id or DEFAULT_SHOP_ID,
            branch_id=branch_id,
            full_name=full_name.strip(),
            phone=phone.strip(),
            email=email.strip().lower(),
            password_hash=password_hash,
            role=role,
            referral_code=self._generate_referral_code(),
            referred_by_id=referred_by_id,
        )
        self._users[record.user_id] = record
        return record

    def is_locked(self, user: UserRecord) -> bool:
        if user.locked_until is None:
            return False

        now = datetime.now(timezone.utc)
        if user.locked_until > now:
            return True

        # Reset counters once the 15-minute lockout expires
        user.failed_login_attempts = 0
        user.locked_until = None
        return False

    def record_failed_login(self, user: UserRecord) -> bool:
        """Increment failed attempts and return True if the account just locked."""
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
            user.locked_until = datetime.now(timezone.utc) + timedelta(
                minutes=LOCKOUT_MINUTES
            )
            return True
        return False

    def reset_login_attempts(self, user: UserRecord) -> None:
        user.failed_login_attempts = 0
        user.locked_until = None


# Shared instance until DB session injection replaces it
user_repo = InMemoryUserRepository()