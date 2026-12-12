"""Validate access tokens against an operator-configured Keycloak realm."""

import os
from pathlib import Path
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

import jwt


@dataclass(frozen=True)
class Settings:
    issuer: str
    audience: str
    jwks_url: str
    ca_file: str | None = None
    audit_file: str = "logs/api.jsonl"
    collector_db: str = "/collector/events.sqlite"
    analytics_db: str = "/analytics/ml.sqlite"
    telemetry_file: str = str(Path(__file__).resolve().parents[1] / 'datasets/telemetry.json')

    def __post_init__(self):
        for value in (self.issuer, self.jwks_url):
            parsed = urlsplit(value)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
                raise ValueError("Issuer and JWKS must be trusted HTTPS URLs without credentials, queries or fragments")
        if not self.audience:
            raise ValueError("An API audience is required")

    @classmethod
    def from_env(cls):
        issuer = os.environ.get("OIDC_ISSUER", "https://id.localtest.me:8443/realms/zero-trust")
        return cls(
            issuer=issuer,
            audience=os.environ.get("OIDC_AUDIENCE", "zero-trust-api"),
            jwks_url=os.environ.get("OIDC_JWKS_URL", issuer + "/protocol/openid-connect/certs"),
            ca_file=os.environ.get("OIDC_CA_FILE"),
            audit_file=os.environ.get("API_AUDIT_FILE", "logs/api.jsonl"),
            collector_db=os.environ.get("COLLECTOR_DB", "/collector/events.sqlite"),
            analytics_db=os.environ.get("ANALYTICS_DB", "/analytics/ml.sqlite"),
            telemetry_file=os.environ.get("API_TELEMETRY_FILE", cls.telemetry_file),
        )


@dataclass(frozen=True)
class Principal:
    subject: str
    roles: frozenset[str]

    @property
    def role(self):
        return "admin" if "admin" in self.roles else "user" if "user" in self.roles else None


class TokenVerifier:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.keys = jwt.PyJWKClient(
            settings.jwks_url,
            ssl_context=ssl.create_default_context(cafile=settings.ca_file),
            timeout=3,
            lifespan=300,
            cache_keys=False,
            cooldown_duration=30,
        )

    def verify(self, token: str) -> Principal:
        if len(token) > 16384:
            raise jwt.InvalidTokenError("Token too large")
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str) or not header["kid"]:
            raise jwt.InvalidTokenError("RS256 and a key ID are required")
        # No discovery/JWKS URL from the token is ever used.
        key = self.keys.get_signing_key_from_jwt(token)
        payload = jwt.decode(
            token, key.key, algorithms=["RS256"],
            issuer=self.settings.issuer, audience=self.settings.audience,
            options={"require": ["iss", "aud", "sub", "exp"]},
            leeway=0,
        )
        if not isinstance(payload["sub"], str) or not payload["sub"]:
            raise jwt.InvalidTokenError("Subject is required")
        roles = payload.get("roles", [])
        if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
            raise jwt.InvalidTokenError("roles must be a string array")
        return Principal(payload["sub"], frozenset(roles) & {"user", "admin"})
