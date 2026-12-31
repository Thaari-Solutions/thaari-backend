from uuid import UUID

from fastapi import APIRouter, Depends

from app.api.deps import get_current_token, verify_branch_access
from app.schemas.auth import TokenPayload

router = APIRouter(prefix="/stock", tags=["Stock"])


@router.get("/branches/{branch_id}")
def get_branch_stock(
    branch_id: UUID,
    token: TokenPayload = Depends(get_current_token),
) -> dict[str, str]:
    # Enforces cross-branch isolation for CASHIER and MANAGER roles
    verify_branch_access(token=token, target_branch_id=branch_id)
    return {
        "branch_id": str(branch_id),
        "shop_id": str(token.shop_id),
        "status": "authorized",
    }