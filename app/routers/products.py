from fastapi import APIRouter, Depends, status

from app.api.deps import require_roles
from app.schemas.auth import TokenPayload, UserRole

router = APIRouter(prefix="/products", tags=["Products"])


@router.get("/")
def list_products() -> dict[str, object]:
    return {"items": [], "detail": "Products endpoint ready for US20 database wiring"}


@router.post("/", status_code=status.HTTP_201_CREATED)
def create_product(
    token: TokenPayload = Depends(require_roles(UserRole.MANAGER, UserRole.OWNER)),
) -> dict[str, str]:
    # Protected by RBAC: only MANAGER and OWNER can add catalogue items
    return {
        "status": "authorized",
        "shop_id": str(token.shop_id),
        "role": token.role.value,
    }