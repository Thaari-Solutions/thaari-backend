import os
from dotenv import load_dotenv

load_dotenv()


def _parse_origins(raw: str) -> list[str]:
    return [origin.strip() for origin in raw.split(",") if origin.strip()]


class Settings:
    database_url: str = os.getenv("DATABASE_URL", "")
    cors_origins: list[str] = _parse_origins(
        os.getenv("CORS_ORIGINS") or "http://localhost:5173"
    )
    jwt_secret: str = os.getenv("JWT_SECRET", "")
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = int(
        os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES") or "60"
    )
    payhere_merchant_id: str = os.getenv("PAYHERE_MERCHANT_ID", "")
    payhere_merchant_secret: str = os.getenv("PAYHERE_MERCHANT_SECRET", "")


settings = Settings()