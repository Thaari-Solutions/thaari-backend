from fastapi import APIRouter

router = APIRouter(prefix="/orders", tags=["Orders & Payments"])


@router.get("/status")
def orders_status() -> dict[str, str]:
    return {"module": "orders", "status": "ready"}