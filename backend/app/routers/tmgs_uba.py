from fastapi import APIRouter

from app.tmgs_uba.routes import tmgs_uba_router

router = APIRouter()

router.include_router(tmgs_uba_router, prefix="/tmgs_uba", tags=["tmgs-uba"])
