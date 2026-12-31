from fastapi import APIRouter

router = APIRouter(prefix="/outfits", tags=["3D Outfits"])


@router.get("/status")
def outfits_status() -> dict[str, str]:
    return {"module": "outfits", "status": "ready"}