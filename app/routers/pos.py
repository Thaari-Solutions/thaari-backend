from fastapi import APIRouter

router = APIRouter(prefix="/pos", tags=["POS"])


@router.get("/status")
def pos_status() -> dict[str, str]:
    return {"module": "pos", "status": "ready"}