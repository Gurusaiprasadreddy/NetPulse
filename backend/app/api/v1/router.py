"""API v1 router registration."""

from fastapi import APIRouter

from app.api import auth
from app.api.v1 import alerts, capture, live, ml, network, sessions, system

api_v1_router = APIRouter(prefix="/api/v1")
for module in (auth, system, capture, live, sessions, alerts, network, ml):
    api_v1_router.include_router(module.router)
