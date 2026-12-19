"""FastAPI entrypoint with strict security headers, CSRF double-submit, HSTS, fail-fast lifecycle, and protected telemetry."""

import asyncio
import contextlib
import hmac
import logging
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, CollectorRegistry, Gauge, generate_latest
from sqlalchemy import func, select, text

from backend.config import get_settings
from backend.database import SessionLocal, init_db
from backend.distributed import DistributedLock, get_redis_client
from backend.events import event_hub
from backend.models import (
    Alert,
    CapaAction,
    ConnectorEndpoint,
    DeadLetterEvent,
    GuardrailAction,
    ShadowAssetFinding,
    SyntheticMonitor,
    Ticket,
    VulnerabilityFinding,
)
from backend.routers.auth_router import router as auth_router
from backend.routers.connector_router import router as connector_router
from backend.routers.enterprise_router import router as enterprise_router
from backend.routers.fullstack_router import router as fullstack_router
from backend.routers.guardrail_router import router as guardrail_router
from backend.routers.ops_router import router as ops_router
from backend.routers.snoc_router import router as snoc_router
from backend.routers.v7_router import router as v7_router
from backend.routers.v8_router import router as v8_router
from backend.seed import seed_demo_data
from backend.services.enterprise_service import verify_service_api_key
from backend.services.ingest_queue import get_queue_depth
from backend.services.watchdog_service import run_watchdog_cycle

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("snoc_flow")

BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"


async def _watchdog_loop(interval_seconds: int) -> None:
    """Periodic autonomous SNOC watchdog loop guarded by distributed mutex lock."""
    while True:
        await asyncio.sleep(interval_seconds)
        with DistributedLock("snoc:watchdog:lock", ttl_seconds=max(interval_seconds - 5, 15)) as lock:
            if not lock.acquired:
                continue
            db = SessionLocal()
            try:
                run_watchdog_cycle(db, request_id="bg-watchdog")
            except Exception as exc:  # noqa: BLE001
                logger.exception("Watchdog background pass failed: %s", exc)
            finally:
                db.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Validate configuration fail-fast, initialize tables, seed baseline, and manage watchdog."""
    settings = get_settings()
    init_db()
    if settings.snoc_seed_demo_data and not settings.is_production:
        db = SessionLocal()
        try:
            seed_demo_data(db)
        finally:
            db.close()

    event_hub.start_redis_listener()

    watchdog_task = None
    if settings.snoc_watchdog_interval_seconds > 0:
        watchdog_task = asyncio.create_task(_watchdog_loop(settings.snoc_watchdog_interval_seconds))

    try:
        yield
    finally:
        event_hub.stop_redis_listener()
        if watchdog_task:
            watchdog_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watchdog_task


_settings = get_settings()
app = FastAPI(
    title="SNOC-Flow Automation Suite",
    version="8.0.0",
    docs_url=None if _settings.is_production else "/api/docs",
    openapi_url=None if _settings.is_production else "/openapi.json",
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-Webhook-Signature",
        "X-Webhook-Timestamp",
        "X-Webhook-Source",
        "X-CSRF-Token",
        "X-API-Key",
    ],
)

_CSRF_EXEMPT_PREFIXES = ("/api/v1/ingest/",)
_CSRF_EXEMPT_PATHS = {"/api/v1/auth/login", "/api/v1/auth/oidc/exchange", "/api/v1/ingest/alert"}


@app.middleware("http")
async def request_context_and_security_headers(request: Request, call_next):
    settings = get_settings()
    request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
    request.state.request_id = request_id

    if settings.is_production and request.url.path in {"/api/docs", "/openapi.json", "/redoc"}:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"error": "Not Found"})

    # Origin + Double-Submit Cookie CSRF defense for cookie-authenticated state-changing calls
    has_cookie_auth = bool(
        request.cookies.get("snoc_access_token") or request.cookies.get("snoc_refresh_token")
    )
    has_bearer_auth = request.headers.get("Authorization", "").startswith("Bearer ")
    is_csrf_exempt = request.url.path in _CSRF_EXEMPT_PATHS or request.url.path.startswith(_CSRF_EXEMPT_PREFIXES)
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and has_cookie_auth:
        origin = request.headers.get("Origin")
        allowed_origins = {o.rstrip("/") for o in settings.cors_origin_list}
        if origin and origin.rstrip("/") not in allowed_origins:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"error": "Permintaan lintas origin ditolak (proteksi CSRF)", "request_id": request_id},
            )
        if settings.snoc_enforce_csrf and not has_bearer_auth and not is_csrf_exempt:
            csrf_cookie = request.cookies.get("snoc_csrf_token", "")
            csrf_header = request.headers.get("X-CSRF-Token", "")
            if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"error": "Token CSRF tidak valid atau hilang (X-CSRF-Token)", "request_id": request_id},
                )

    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if settings.snoc_secure_cookies or settings.is_production:
        response.headers["Strict-Transport-Security"] = (
            f"max-age={settings.snoc_hsts_max_age}; includeSubDomains"
        )
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "object-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    return response


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException):
    request_id = getattr(request.state, "request_id", "-")
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.detail, "request_id": request_id},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    request_id = getattr(request.state, "request_id", "-")
    logger.exception("Unhandled error request_id=%s", request_id, exc_info=exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "Terjadi kesalahan internal server", "request_id": request_id},
    )


@app.get("/api/v1/health")
def health_check() -> dict:
    return {"status": "ok", "service": "snoc-flow", "version": "8.0.0", "mode": get_settings().snoc_execution_mode}


@app.get("/api/v1/ready")
def readiness_check() -> Response:
    """Deep readiness probe checking SQLAlchemy DB connectivity and Redis (when configured)."""
    db_status = "error"
    redis_status = "not_configured"
    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        db_status = "ok"
    except Exception as exc:  # noqa: BLE001
        logger.warning("Readiness DB check failed: %s", exc)
    finally:
        db.close()

    client = get_redis_client()
    if client is not None:
        try:
            client.ping()
            redis_status = "ok"
        except Exception as exc:  # noqa: BLE001
            logger.warning("Readiness Redis check failed: %s", exc)
            redis_status = "error"
    elif get_settings().snoc_redis_url.strip():
        redis_status = "error"

    ready = db_status == "ok" and redis_status in {"ok", "not_configured"}
    payload = {
        "status": "ready" if ready else "not_ready",
        "service": "snoc-flow",
        "version": "8.0.0",
        "database": db_status,
        "redis": redis_status,
    }
    return JSONResponse(
        status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload,
    )


@app.get("/api/v1/system/public-config")
def public_system_config() -> dict:
    """Expose non-sensitive frontend configuration flags (never secrets or passwords)."""
    settings = get_settings()
    return {
        "app_env": settings.snoc_app_env,
        "demo_mode": bool(not settings.is_production and settings.snoc_seed_demo_data),
        "execution_mode": settings.snoc_execution_mode,
        "csrf_header": "X-CSRF-Token",
    }


@app.get("/metrics", include_in_schema=False)
def prometheus_metrics(request: Request) -> Response:
    """Expose live operational telemetry metrics, protected by Bearer token or scoped API key."""
    settings = get_settings()
    expected_token = settings.snoc_metrics_token.strip()
    api_key_hdr = request.headers.get("X-API-Key", "").strip()
    auth_ok = False

    if api_key_hdr:
        db_auth = SessionLocal()
        try:
            auth_ok = verify_service_api_key(db_auth, api_key_hdr, required_scope="read:metrics") is not None
        finally:
            db_auth.close()
        if not auth_ok:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Service API Key /metrics tidak valid atau kurang scope read:metrics",
            )
    elif expected_token or settings.is_production:
        auth_header = request.headers.get("Authorization", "")
        provided = auth_header[len("Bearer ") :].strip() if auth_header.startswith("Bearer ") else ""
        if not expected_token or not provided or not hmac.compare_digest(expected_token, provided):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token autentikasi /metrics diperlukan",
            )

    registry = CollectorRegistry()
    g_alerts = Gauge("snoc_alerts_total", "Total ingested NOC/SOC alerts", registry=registry)
    g_open = Gauge("snoc_open_tickets", "Currently open SNOC tickets", registry=registry)
    g_dlq = Gauge("snoc_dlq_pending", "Pending Dead-Letter Queue events", registry=registry)
    g_allow = Gauge("snoc_guardrail_allowlist_blocks", "Dangerous actions stopped by Allowlist", registry=registry)
    g_muted = Gauge("snoc_suppressed_maintenance_alerts", "Alerts suppressed by active maintenance windows", registry=registry)
    g_mon_down = Gauge("snoc_monitors_down", "Full-stack synthetic monitors currently DOWN or DEGRADED", registry=registry)
    g_vulns_ch = Gauge("snoc_vulns_open_critical_high", "Open Critical/High CVE findings", registry=registry)
    g_capa_od = Gauge("snoc_capa_overdue", "Overdue ISO 9001 CAPA items", registry=registry)
    g_shadow = Gauge("snoc_shadow_assets_unmanaged", "Detected unmanaged Shadow IT hosts", registry=registry)
    g_qdepth = Gauge("snoc_ingest_queue_depth", "Pending items in async alert ingestion queue", registry=registry)
    g_conn = Gauge("snoc_connectors_active", "Enabled Universal Connector endpoints", registry=registry)

    db = SessionLocal()
    try:
        g_alerts.set(int(db.scalar(select(func.count(Alert.id))) or 0))
        g_open.set(int(db.scalar(select(func.count(Ticket.id)).where(Ticket.status != "RESOLVED")) or 0))
        g_dlq.set(int(db.scalar(select(func.count(DeadLetterEvent.id)).where(DeadLetterEvent.status == "PENDING")) or 0))
        g_allow.set(
            int(
                db.scalar(select(func.count(GuardrailAction.id)).where(GuardrailAction.status == "BLOCKED_BY_ALLOWLIST"))
                or 0
            )
        )
        g_muted.set(int(db.scalar(select(func.count(Alert.id)).where(Alert.suppressed_reason.is_not(None))) or 0))
        g_mon_down.set(
            int(
                db.scalar(
                    select(func.count(SyntheticMonitor.id)).where(SyntheticMonitor.last_status.in_(["DOWN", "DEGRADED"]))
                )
                or 0
            )
        )
        g_vulns_ch.set(
            int(
                db.scalar(
                    select(func.count(VulnerabilityFinding.id)).where(
                        VulnerabilityFinding.severity.in_(["CRITICAL", "HIGH"]),
                        VulnerabilityFinding.status.in_(["OPEN", "IN_REMEDIATION"]),
                    )
                )
                or 0
            )
        )
        g_capa_od.set(
            int(db.scalar(select(func.count(CapaAction.id)).where(CapaAction.status == "OVERDUE")) or 0)
        )
        g_shadow.set(
            int(db.scalar(select(func.count(ShadowAssetFinding.id)).where(ShadowAssetFinding.status == "UNMANAGED")) or 0)
        )
        g_qdepth.set(int(get_queue_depth()))
        g_conn.set(int(db.scalar(select(func.count(ConnectorEndpoint.id)).where(ConnectorEndpoint.is_enabled.is_(True))) or 0))
    finally:
        db.close()

    return Response(content=generate_latest(registry), media_type=CONTENT_TYPE_LATEST)


app.include_router(auth_router)
app.include_router(snoc_router)
app.include_router(guardrail_router)
app.include_router(ops_router)
app.include_router(fullstack_router)
app.include_router(enterprise_router)
app.include_router(connector_router)
app.include_router(v7_router)
app.include_router(v8_router)

if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_index():
        return FileResponse(str(FRONTEND_DIR / "index.html"))
