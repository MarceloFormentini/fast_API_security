from fastapi import APIRouter

from app.api.routes.auth import router as auth_router
from app.api.routes.permissions import router as permissions_router
from app.api.routes.teams import router as teams_router

api_router = APIRouter()
api_router.include_router(auth_router)
api_router.include_router(permissions_router)
api_router.include_router(teams_router)
