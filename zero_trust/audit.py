"""Minimal JSONL audit records. Never serialize requests, headers or exceptions."""

import hashlib
import json
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def request_id(value):
    return value if value and re.fullmatch(r"[a-fA-F0-9-]{16,64}", value) else uuid.uuid4().hex


class AuditLog:
    def __init__(self, path, service="api"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.service = service
        self.lock = threading.Lock()

    def write(self, request, status):
        principal = getattr(request.state, "principal", None)
        route = request.scope.get("route")
        # Route templates prevent secrets supplied in URL paths from entering logs.
        endpoint = getattr(route, "path", None) or "/unmatched"
        event = getattr(request.state, "event_type", "http_request")
        if status == 401:
            event = "authentication_failed"
        elif status == 403:
            event = "authorization_denied"
        record = {
            "timestamp": utc_now(), "service": self.service, "event_type": event,
            "user_id": hashlib.sha256(principal.subject.encode()).hexdigest() if principal else None,
            "role": principal.role if principal else None,
            "source_ip": getattr(request.state, "source_ip", None),
            "peer_ip": request.client.host if request.client else None,
            "endpoint": endpoint, "status_code": status,
            "method": request.method if request.method in {"GET", "POST", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE"} else "OTHER",
            "request_id": request.state.request_id,
        }
        with self.lock, self.path.open("a", encoding="utf-8") as output:
            output.write(json.dumps(record, separators=(",", ":")) + "\n")
