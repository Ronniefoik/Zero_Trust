"""Server-side API bridge for Adam's frontend; OAuth2-Proxy owns authentication.

No browser token endpoint and no arbitrary upstream proxying are exposed.
"""

import hashlib
import hmac
import os
import ssl
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlencode

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException

from .audit import AuditLog, request_id

STATIC_DIR = Path(__file__).resolve().parent / "static"
CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _prefers_html(accept: str) -> bool:
    if not accept or len(accept) > 1024:
        return False
    html_q = 0.0
    json_q = 0.0
    for item in accept.split(","):
        parts = [part.strip() for part in item.split(";") if part.strip()]
        if not parts:
            continue
        media_type = parts[0].lower()
        quality = 1.0
        for param in parts[1:]:
            key, sep, val = param.partition("=")
            if sep and key.strip().lower() == "q":
                try:
                    quality = float(val.strip())
                except ValueError:
                    quality = 0.0
                break
        if not (0.0 < quality <= 1.0):
            continue
        if media_type in {"text/html", "application/xhtml+xml"}:
            html_q = max(html_q, quality)
        elif media_type == "application/json":
            json_q = max(json_q, quality)
    return html_q > 0.0 and html_q >= json_q


def _static_response(filename: str, media_type: str) -> Response:
    asset = STATIC_DIR / filename
    try:
        content = asset.read_bytes()
    except OSError:
        raise HTTPException(404, "not_found") from None
    return Response(content=content, media_type=media_type)


def create_app(client=None, secret=None, audit_file=None):
    origin = os.environ.get("PUBLIC_ORIGIN", "https://id.localtest.me:8443")
    secret = secret or Path(os.environ["BFF_CSRF_SECRET_FILE"]).read_bytes().strip()
    if len(secret) < 32:
        raise ValueError("A separate BFF CSRF secret of at least 32 bytes is required")
    audit = AuditLog(audit_file or os.environ.get("BFF_AUDIT_FILE", "logs/application.jsonl"), "application")

    @asynccontextmanager
    async def lifespan(app):
        if client is not None:
            app.state.api = client
            yield
        else:
            context = ssl.create_default_context(cafile=os.environ["API_CA_FILE"])
            context.load_cert_chain(os.environ["API_CLIENT_CERT"], os.environ["API_CLIENT_KEY"])
            async with httpx.AsyncClient(
                base_url="https://api:8443", verify=context, timeout=5,
                trust_env=False, follow_redirects=False,
            ) as upstream:
                app.state.api = upstream
                yield

    app = FastAPI(title="Zero Trust BFF", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.exception_handler(StarletteHTTPException)
    async def error(_request, exc):
        detail = {"Not Found": "not_found", "Method Not Allowed": "method_not_allowed"}.get(exc.detail, exc.detail)
        return JSONResponse({"error": detail}, status_code=exc.status_code)

    @app.middleware("http")
    async def record(request: Request, call_next):
        request.state.request_id = request_id(request.headers.get("X-Request-ID"))
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "same-origin"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Content-Security-Policy"] = CSP_POLICY
            response.headers["X-Request-ID"] = request.state.request_id
            return response
        finally:
            audit.write(request, status)

    def token(request):
        value = request.headers.get("X-Forwarded-Access-Token", "")
        if not value or len(value) > 16384:
            raise HTTPException(401, "authentication_required")
        return value

    def csrf_value(access_token):
        return hmac.new(secret, access_token.encode(), hashlib.sha256).hexdigest()

    def check_csrf(request):
        expected = csrf_value(token(request))
        if request.headers.get("Origin") != origin or not all(
            hmac.compare_digest(expected.encode(), value.encode())
            for value in (request.cookies.get("__Host-zt-csrf", ""), request.headers.get("X-CSRF-Token", ""))
        ):
            raise HTTPException(403, "csrf_failed")

    async def forward(request, path):
        access_token = token(request)
        if request.method == "POST":
            check_csrf(request)
        headers = {"Authorization": "Bearer " + access_token, "X-Request-ID": request.state.request_id}
        # Nginx overwrites this field; OAuth2-Proxy is the only BFF ingress.
        source = request.headers.get("X-Real-IP", "")
        if source:
            headers["X-Forwarded-For"] = source
        try:
            upstream = await request.app.state.api.request(request.method, path, headers=headers)
            body = upstream.json()
        except (httpx.HTTPError, ValueError):
            raise HTTPException(502, "api_unavailable") from None
        # Never forward upstream cookies, redirects or authentication headers containing credentials.
        return JSONResponse(body, status_code=upstream.status_code)

    @app.get("/")
    def index(request: Request):
        if _prefers_html(request.headers.get("Accept", "")):
            return _static_response("index.html", "text/html; charset=utf-8")
        return {"service": "zero-trust-bff", "frontend": "ready", "session": "/session"}

    @app.get("/static/styles.css")
    def styles():
        return _static_response("styles.css", "text/css; charset=utf-8")

    @app.get("/static/app.js")
    def script():
        return _static_response("app.js", "text/javascript; charset=utf-8")

    @app.get("/static/favicon.svg")
    def favicon():
        return _static_response("favicon.svg", "image/svg+xml")

    @app.get("/session")
    def session(request: Request):
        value = csrf_value(token(request))
        response = JSONResponse({"csrf_token": value})
        response.set_cookie("__Host-zt-csrf", value, secure=True, httponly=True, samesite="lax", max_age=300)
        return response

    @app.get("/api/telemetry")
    async def telemetry(request: Request):
        return await forward(request, "/api/telemetry")

    @app.get("/api/alerts")
    async def alerts(request: Request):
        return await forward(request, "/api/alerts")

    @app.get('/api/security-alerts')
    async def security_alerts(request: Request):
        return await forward(request, '/api/security-alerts')

    @app.get('/api/metrics')
    async def metrics(request: Request):
        return await forward(request, '/api/metrics')

    @app.post("/api/alerts/{alert_id}/ack")
    async def acknowledge(alert_id: str, request: Request):
        if alert_id != "ALT-001":
            raise HTTPException(404, "alert_not_found")
        return await forward(request, "/api/alerts/ALT-001/ack")

    @app.post("/logout")
    def logout(request: Request):
        check_csrf(request)
        end_session = origin + "/realms/zero-trust/protocol/openid-connect/logout?" + urlencode({
            "client_id": "zero-trust-gateway", "post_logout_redirect_uri": origin + "/",
        })
        # fetch cannot turn a redirect into a top-level browser navigation.
        response = JSONResponse({"redirect_url": "/oauth2/sign_out?" + urlencode({"rd": end_session})})
        response.delete_cookie("__Host-zt-csrf", secure=True, httponly=True, samesite="lax")
        return response

    return app
