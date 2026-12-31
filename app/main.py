from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.routers import ai_finder, auth, orders, outfits, pos, products, stock

app = FastAPI(title="Thaari Solutions API")

# Allow frontend dev/prod origins configured in .env
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount modular domain routers under a shared v1 API prefix
API_V1_PREFIX = "/api/v1"
app.include_router(auth.router, prefix=API_V1_PREFIX)
app.include_router(products.router, prefix=API_V1_PREFIX)
app.include_router(stock.router, prefix=API_V1_PREFIX)
app.include_router(pos.router, prefix=API_V1_PREFIX)
app.include_router(orders.router, prefix=API_V1_PREFIX)
app.include_router(ai_finder.router, prefix=API_V1_PREFIX)
app.include_router(outfits.router, prefix=API_V1_PREFIX)


@app.get("/api/health", tags=["Health"])
def health():
    # Lightweight readiness probe for deployments and local setup checks
    return {"status": "ok"}