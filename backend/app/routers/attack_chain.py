from fastapi import APIRouter

from app.attack_chain.routes import attack_chain_router

router = APIRouter()

router.include_router(attack_chain_router, prefix="/attack_chains", tags=["attack-chains"])
