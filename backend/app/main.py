"""FastAPI application entry point.

Run with:  uvicorn app.main:app --reload --port 8000
API docs:  http://localhost:8000/docs
"""
import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import analytics, auth, datasets, health, models_api, reports, scans
from app.config import get_settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

settings = get_settings()
app = FastAPI(
    title="PhishGuard API",
    description=(
        "Real-Time Phishing URL Detection System using Machine Learning and Multi-Layer URL Analysis. "
        "Authenticate via POST /api/auth/login and use the returned bearer token."
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "PUT", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["Content-Disposition", "Retry-After"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    errors = []
    for e in exc.errors():
        loc = ".".join(str(p) for p in e.get("loc", []) if p != "body")
        errors.append(f"{loc}: {e.get('msg')}" if loc else e.get("msg"))
    return JSONResponse(status_code=422, content={"detail": "; ".join(errors), "errors": exc.errors()},)


for r in (health.router, auth.router, scans.router, analytics.router, datasets.router, models_api.router,
          reports.router):
    app.include_router(r)


@app.get("/", include_in_schema=False)
def root():
    return {"name": "PhishGuard API", "docs": "/docs", "health": "/api/health"}
