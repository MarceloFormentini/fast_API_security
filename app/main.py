from uuid import UUID, uuid4

from fastapi import FastAPI, Request

from app.api.v1.router import api_router
from app.core.config import settings

docs_url = None if settings.is_production else "/docs"
redoc_url = None if settings.is_production else "/redoc"
openapi_url = None if settings.is_production else "/openapi.json"

app = FastAPI(
    title="FastAPI Authentication API",
    docs_url=docs_url,
    redoc_url=redoc_url,
    openapi_url=openapi_url,
)
app.include_router(api_router)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    supplied_correlation_id = request.headers.get("X-Correlation-ID", "")
    try:
        correlation_id = (
            str(UUID(supplied_correlation_id))
            if len(supplied_correlation_id) == 36
            else str(uuid4())
        )
    except ValueError:
        correlation_id = str(uuid4())
    request.state.correlation_id = correlation_id

    response = await call_next(request)
    response.headers["X-Correlation-ID"] = correlation_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    if settings.is_production:
        response.headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains"
        )

    docs_path = request.url.path.startswith(("/docs", "/redoc"))
    if not docs_path and request.url.path != "/openapi.json":
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )

    return response