"""Private resource server. Production entrypoint is zero_trust.serve (mandatory mTLS)."""

import ipaddress
import threading
from typing import Literal

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

from .audit import AuditLog, request_id, utc_now
from .auth import Settings, TokenVerifier


class TelemetryItem(BaseModel):
    id: str
    stan: str
    segment: str
    last_check: str


class TelemetryResponse(BaseModel):
    items: list[TelemetryItem]


class AlertItem(BaseModel):
    id: str
    severity: str
    summary: str
    status: Literal["otwarty", "potwierdzony"]


class AlertsResponse(BaseModel):
    items: list[AlertItem]


class AcknowledgeResponse(BaseModel):
    id: str
    status: Literal["potwierdzony"]


def create_app(settings=None, verifier=None):
    settings = settings or Settings.from_env()
    verifier = verifier or TokenVerifier(settings)
    audit = AuditLog(settings.audit_file)
    app = FastAPI(title="Zero Trust API", version="1.0.0", docs_url=None, redoc_url=None)
    app.state.alert_status = "otwarty"
    lock = threading.Lock()
    bearer = HTTPBearer(auto_error=False)

    @app.exception_handler(StarletteHTTPException)
    async def api_error(_request, exc):
        detail = {"Not Found": "not_found", "Method Not Allowed": "method_not_allowed"}.get(exc.detail, exc.detail)
        return JSONResponse({"error": detail}, status_code=exc.status_code, headers=exc.headers)

    @app.middleware("http")
    async def record_request(request: Request, call_next):
        request.state.request_id = request_id(request.headers.get("X-Request-ID"))
        # Only the certificate-bearing BFF can call this deployed listener.
        try:
            request.state.source_ip = str(ipaddress.ip_address(request.headers.get("X-Forwarded-For", "")))
        except ValueError:
            request.state.source_ip = None
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers["X-Request-ID"] = request.state.request_id
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            return response
        finally:
            audit.write(request, status)

    def permission(required):
        def authorize(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
            if credentials is None:
                raise HTTPException(401, "authentication_required", headers={"WWW-Authenticate": "Bearer"})
            try:
                principal = verifier.verify(credentials.credentials)
            except (jwt.PyJWTError, ValueError, TypeError):
                raise HTTPException(401, "invalid_or_expired_token", headers={"WWW-Authenticate": "Bearer"}) from None
            request.state.principal = principal
            allowed = {"admin"} if required == "alerts:ack" else {"user", "admin"}
            if not principal.roles & allowed:
                raise HTTPException(403, "insufficient_scope")
            return principal
        return authorize

    @app.get("/healthz")
    def health():
        return {"status": "ok", "service": "local-business-api"}

    @app.get("/api/telemetry", response_model=TelemetryResponse, dependencies=[Depends(permission("telemetry:read"))])
    def telemetry(request: Request):
        request.state.event_type = "telemetry_read"
        return {"items": [{"id": "local-api-01", "stan": "działa", "segment": "lokalny", "last_check": utc_now()}]}

    @app.get("/api/alerts", response_model=AlertsResponse, dependencies=[Depends(permission("alerts:read"))])
    def alerts(request: Request):
        request.state.event_type = "alerts_read"
        with lock:
            status = app.state.alert_status
        return {"items": [{"id": "ALT-001", "severity": "medium", "summary": "Trzy nieudane próby logowania w krótkim czasie", "status": status}]}

    @app.post("/api/alerts/{alert_id}/ack", response_model=AcknowledgeResponse, dependencies=[Depends(permission("alerts:ack"))])
    def acknowledge(alert_id: str, request: Request):
        if alert_id != "ALT-001":
            raise HTTPException(404, "alert_not_found")
        with lock:
            app.state.alert_status = "potwierdzony"
        request.state.event_type = "alert_acknowledged"
        return {"id": "ALT-001", "status": "potwierdzony"}

    return app
