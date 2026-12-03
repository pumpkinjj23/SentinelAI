from collections import defaultdict, deque
import json
import logging
import time
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from app.api.routes import router as api_router
from app.core.config import settings
from app.core.database import Base, SessionLocal, engine
from app.models.alert import SecurityAlert
from app.services.normalizer import parse_csv_content
from app.services.triage_pipeline import (
    DEFAULT_WORKSPACE_ID,
    SECONDARY_WORKSPACE_ID,
    ensure_default_workspaces,
    process_batch_alerts,
)

FRONTEND_DIST_DIR = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"


def seed_initial_data_if_empty():
    db = SessionLocal()
    try:
        ensure_default_workspaces(db)
        ws1_count = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.workspace_id == DEFAULT_WORKSPACE_ID)
            .count()
        )
        if ws1_count == 0:
            records = []
            wazuh_path = settings.DATASETS_DIR / "sample_wazuh_alerts.json"
            csv_path = settings.DATASETS_DIR / "sample_security_logs.csv"
            if wazuh_path.exists():
                records.extend(json.loads(wazuh_path.read_text(encoding="utf-8")))
            if csv_path.exists():
                records.extend(parse_csv_content(csv_path.read_bytes()))
            if records:
                process_batch_alerts(
                    db,
                    records,
                    workspace_id=DEFAULT_WORKSPACE_ID,
                    source_type="Standard Dataset",
                    filename="sample_wazuh_alerts.json + sample_security_logs.csv",
                )

        ws2_count = (
            db.query(SecurityAlert)
            .filter(SecurityAlert.workspace_id == SECONDARY_WORKSPACE_ID)
            .count()
        )
        if ws2_count == 0:
            csv_path = settings.DATASETS_DIR / "sample_security_logs.csv"
            if csv_path.exists():
                csv_records = parse_csv_content(csv_path.read_bytes())
                if csv_records:
                    process_batch_alerts(
                        db,
                        csv_records[:3],
                        workspace_id=SECONDARY_WORKSPACE_ID,
                        source_type="CSV Upload",
                        filename="testing_workspace_logs.csv",
                    )
    except Exception as exc:
        print(f"[SentinelAI] Seed warning: {exc}")
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    # Purge any expired ephemeral sessions on startup instead of pre-seeding shared workspaces
    from app.api.routes import purge_expired_sessions

    db = SessionLocal()
    try:
        purge_expired_sessions(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "แพลตฟอร์มปัญญาประดิษฐ์สำหรับวิเคราะห์ คัดกรอง และจัดลำดับความสำคัญของการแจ้งเตือนภัยคุกคามทางไซเบอร์ "
        "(AI-Powered SOC Alert Triage and Threat Prioritization Platform)"
    ),
    lifespan=lifespan,
)

allowed_origins = [
    origin.strip()
    for origin in settings.ALLOWED_ORIGINS.split(",")
    if origin.strip() and origin.strip() != "*"
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "X-API-Key", "X-Session-Token"],
)


api_logger = logging.getLogger("sentinelai.api")
if not api_logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    api_logger.addHandler(_handler)
    api_logger.setLevel(logging.INFO)

_RATE_LIMIT_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


def reset_rate_limiter() -> None:
    _RATE_LIMIT_BUCKETS.clear()


@app.middleware("http")
async def security_guard_and_headers(request: Request, call_next):
    start_time = time.perf_counter()
    client_ip = request.client.host if request.client else "unknown"

    # Sliding-window per-client rate limiting for API endpoints
    limit = max(0, int(getattr(settings, "RATE_LIMIT_PER_MINUTE", 300)))
    if limit > 0 and request.url.path.startswith("/api"):
        now = time.monotonic()
        bucket = _RATE_LIMIT_BUCKETS[client_ip]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= limit:
            api_logger.warning(
                "rate_limit_exceeded client=%s path=%s limit=%s",
                client_ip,
                request.url.path,
                limit,
            )
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": "60"},
                content={"detail": f"Rate limit exceeded ({limit} requests/minute). Please retry shortly."},
            )
        bucket.append(now)

    # Optional static API token guard when API_AUTH_TOKEN is configured
    if settings.API_AUTH_TOKEN and request.url.path.startswith("/api"):
        token = request.headers.get("X-API-Key") or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
        if token != settings.API_AUTH_TOKEN:
            api_logger.warning("unauthorized_api_token client=%s path=%s", client_ip, request.url.path)
            return JSONResponse(status_code=401, content={"detail": "Unauthorized: invalid or missing API token"})

    response = await call_next(request)
    duration_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
    if request.url.path.startswith("/api"):
        session_prefix = (request.headers.get("X-Session-Token") or "")[:8] or "none"
        api_logger.info(
            "method=%s path=%s status=%s client=%s session=%s duration_ms=%.2f",
            request.method,
            request.url.path,
            response.status_code,
            client_ip,
            session_prefix,
            duration_ms,
        )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path.startswith("/api"):
        response.headers["Cache-Control"] = "no-store"
    return response

app.include_router(api_router)


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "service": "SentinelAI Backend",
        "version": settings.APP_VERSION,
        "ai_provider": settings.AI_PROVIDER,
        "ioc_mode": settings.IOC_MODE,
    }


@app.get("/app.bundle.js", include_in_schema=False)
def serve_frontend_bundle():
    bundle_path = FRONTEND_DIST_DIR / "app.bundle.js"
    if bundle_path.exists():
        return FileResponse(bundle_path, media_type="application/javascript")
    return {"detail": "Frontend bundle not built yet."}


@app.get("/", include_in_schema=False)
def serve_frontend_index():
    index_path = FRONTEND_DIST_DIR / "index.html"
    if index_path.exists():
        return FileResponse(index_path, media_type="text/html")
    return {"message": "SentinelAI API is running. Visit /docs for Swagger UI."}
