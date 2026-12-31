from fastapi import APIRouter

router = APIRouter(prefix="/ai-finder", tags=["AI Finder"])


@router.get("/status")
def ai_finder_status() -> dict[str, str]:
    return {"module": "ai-finder", "status": "ready"}