# Zero Trust architecture — approved local MVP

Decision baseline: 11 December 2026. **Security dashboard, Keycloak, FastAPI, local Docker first.** This describes the implemented configuration and remaining runtime acceptance work; it is not evidence that the full stack has passed acceptance.

## Components and trust boundaries

```mermaid
flowchart LR
    Browser[Browser] -->|HTTPS :8443| Gateway[Nginx]
    Gateway --> OAuth[OAuth2-Proxy]
    OAuth <-->|OIDC Code + PKCE| Keycloak[Keycloak]
    OAuth --> Redis[Redis session store]
    OAuth --> BFF[Frontend / BFF bridge]
    BFF -->|HTTPS + mTLS + user access token| API[FastAPI]
    API -->|HTTPS JWKS, server CA verification| Keycloak
    Keycloak -. JSONL .-> Collector[SQLite collector / rule alerts]
    Gateway -. JSONL .-> Collector
    BFF -. JSONL .-> Collector
    API -. JSONL .-> Collector
```

| Boundary/network | Members | Purpose |
|---|---|---|
| `edge` | Nginx, OAuth2-Proxy, Keycloak | Browser ingress and OIDC routing |
| `application` | OAuth2-Proxy, BFF | Authenticated application ingress |
| `api` | BFF, FastAPI | Private business requests protected by mTLS |
| `identity` | FastAPI, Keycloak, one-shot volume initializer | API access to public signing keys |
| `sessions` | OAuth2-Proxy, Redis | Password-protected server-side sessions; no host port |
| `telemetry` | Collector | Operator-only collector; source logs mounted read-only |

All private Docker networks are internal. The host-facing `edge` bridge allows host port publishing and outbound connectivity. Only Nginx publishes a host port, bound to `127.0.0.1:8443`. FastAPI shares no network with Nginx or OAuth2-Proxy. The collector reads source volumes rather than requiring access to application networks. Container isolation is the local demonstration boundary; a real cloud-to-local link is deferred.

TLS termination: Nginx serves the public browser connection; Keycloak also serves internal HTTPS for JWKS. Uvicorn terminates API TLS and requires a certificate issued by the separate BFF client CA. Internal Nginx/OAuth2-Proxy/BFF hops use HTTP within isolated local networks. Host/Docker administrators remain trusted. Container networks alone do not authenticate a peer against a compromised co-located service.

## Authentication, authorization and session contract

- Realm: `zero-trust`; canonical issuer: `https://id.localtest.me:8443/realms/zero-trust`.
- OAuth confidential client: `zero-trust-gateway`, Code Flow with PKCE S256. Password grant and self-registration remain disabled. Both test accounts require TOTP enrollment.
- Access token: RS256, `aud` contains `zero-trust-api`, nonempty `sub`, required `exp`, `roles` is an array. Lifetime: 300 seconds. `user` grants read; `admin` grants read and acknowledgement.
- FastAPI independently verifies signature, allowed algorithm, issuer, audience, subject and expiry; it checks `nbf` and `iat` if present. No leeway. Roles are read only from the verified token. Valid identities without a recognized role receive 403.
- JWKS is operator-configured: `https://keycloak:8443/realms/zero-trust/protocol/openid-connect/certs`. This transport URL differs from the canonical issuer intentionally; TLS verifies the `keycloak` SAN. Tokens cannot override either URL. Cache TTL 300 seconds, request timeout 3 seconds, unknown-key refresh cooldown 30 seconds; no unbounded retry. An unknown rotated key may be rejected during cooldown. Verification failures fail closed with 401. Cached keys can work until cache expiry during an IdP outage.
- OAuth2-Proxy owns the session and forwards the access token to the private BFF using `X-Forwarded-Access-Token`. Nginx strips client-supplied identity and token headers and overwrites correlation/IP headers. BFF forwards `Authorization: Bearer ...` to FastAPI. Tokens are stored in encrypted Redis sessions; the browser receives only a session ticket. Redis is password-protected and isolated on the sessions network. Persistence is disabled, so Redis restart ends active gateway sessions. Tokens never appear in browser responses or storage.
- Browser cookie: `__Host-zt`, Secure, HttpOnly, SameSite=Lax, five-minute expiry. `/session` supplies a session-bound HMAC CSRF token and a matching HttpOnly cookie. For POST, the BFF requires exact public Origin plus the CSRF header and cookie. No cross-origin access is enabled.
- Logout: POST `/logout` passes CSRF validation, clears the CSRF cookie and returns a fixed `redirect_url` for frontend navigation through OAuth2-Proxy sign-out to Keycloak's end-session endpoint. Keycloak may request user confirmation because no ID token is sent to the browser. Confirming ends SSO. Already-issued JWTs can remain valid until `exp`; instant global revocation is not implemented.

Keycloak public routes are proxied by Nginx. Administrative `/admin/` routes remain blocked; administration requires operator access inside Docker. Initial realm import applies only to a new Keycloak data volume. Existing realms require deliberate administrative migration, not deleting volumes.

## API and data flow

| Endpoint | Required role | Success |
|---|---|---|
| `GET /healthz` | No JWT, but API mTLS is still mandatory | Minimal process health |
| `GET /api/telemetry` | `user` or `admin` | Existing synthetic telemetry list |
| `GET /api/alerts` | `user` or `admin` | Existing synthetic alert `ALT-001` |
| `POST /api/alerts/{alert_id}/ack` | `admin` | `{"id":"ALT-001","status":"potwierdzony"}` |

Preserve existing list response shapes and Polish field values; roles change from the standalone `audytor`/`operator` to `user`/`admin`. Alert status starts as `otwarty`; acknowledgement is idempotent and resets on API restart. One worker owns in-memory demo state. The dashboard's synthetic alert is separate from the collector's detected security alerts, which remain operator-only.

Missing/invalid authentication: 401 with `WWW-Authenticate: Bearer`; insufficient permission: 403; unknown resource: 404. Errors use `{"error":"..."}`. Integrated API exposes no local login/logout and grants no permissions from identity headers. The original `local_api.py` and its scripts remain a separate standalone demonstration.

1. Browser opens the HTTPS gateway; OAuth2-Proxy redirects to Keycloak when no session exists.
2. Keycloak authenticates password plus TOTP; Code + PKCE establishes the gateway session.
3. OAuth2-Proxy forwards the authenticated request and access token to the BFF.
4. Frontend reads `/session` and includes its CSRF token in `X-CSRF-Token` for POST actions.
5. BFF forwards only explicit resource routes, the access token, trusted client IP and correlation ID over mTLS. It returns API JSON, not upstream cookies or tokens.
6. FastAPI authenticates and authorizes independently, logs the result, and returns it through the BFF.

## Secrets and telemetry

`setup_secrets.py` creates a new directory outside the repository and refuses overwrite. POSIX directory mode is 0700; Windows ACL restricts access to the current user and SYSTEM. Individual files are readable for container UID mapping; the protected parent directory controls host access. Mount each key only into its consumer. Server/client CA private keys stay on the host. Demo certificates expire after 30 days; renewal is manual. Never disable TLS verification.

Nginx generates `request_id`; BFF/API propagate it and generate a random fallback for invalid/missing values. It is not proof of identity. API audit schema: `timestamp`, `service`, `event_type`, hashed `user_id`, `role`, `source_ip`, `peer_ip`, route-template `endpoint`, `status_code`, `method`, `request_id`. `source_ip` is supplied by the certificate-bearing BFF; `peer_ip` is the actual connection peer. No query strings, raw dynamic paths, credentials, bodies or tokens are recorded. The collector's normalized schema currently drops `peer_ip`; API source logs retain it. API user IDs are SHA-256 pseudonyms; Keycloak IDs are not yet normalized identically, so cross-source user correlation is limited. Request IDs correlate proxy/BFF/API; IdP does not necessarily supply them.

Collector polls read-only JSONL volumes for all four components and runs existing anomaly rules. Restart replay, deduplication, retention/rotation and resilient delivery remain documented demo limitations. No trained ML model is included.

## Responsibilities and acceptance

| Owner | Delivery |
|---|---|
| Ronnie | Architecture/contracts, FastAPI/JWT/roles, API container and audit, mTLS integration and API test handover |
| Sebastian | Keycloak/gateway/MFA, certificates with Ronnie, collector and rule alerts, actual identity/session acceptance |
| Adam | Dashboard UI using the supplied BFF bridge, loading/401/403 handling and logout UI |
| Fabian | Repeatable end-to-end/negative tests and evidence, independent telemetry evaluation |
| Adrian | Integrated Compose startup, CI/pipeline and final demonstration/report |

Automated coverage: real RSA signatures, HTTPS JWKS caching/rotation/cooldown/outage, token claim failures, role matrix, safe audit events, BFF CSRF/token forwarding/logout URL, live TLS rejection without a valid client certificate, certificate setup safeguards and static Compose boundaries. Original API primitive tests remain.

The disposable local Docker run passed core integration checks (see [validation results](VALIDATION.md)); repeat the checklist below for team acceptance:

- [ ] All services start; Keycloak discovery and token claims match the contract.
- [ ] Both accounts enroll TOTP and log in; browser session/expiry/Keycloak logout confirmed.
- [ ] User reads succeed; user acknowledgement is 403; admin acknowledgement succeeds.
- [ ] Forged/expired/wrong-audience tokens produce 401 at the actual API.
- [ ] No/untrusted client certificate fails TLS; valid BFF certificate succeeds.
- [ ] API is unreachable through a published host port and from the gateway's network.
- [ ] Four real sources reach the collector; correlation and secret-free logs verified.
- [ ] Synthetic failures produce an operator-visible alert; capture safe evidence.

The local dashboard UI, team-environment acceptance, real hybrid deployment, durable application state, production IdP/storage/PKI and ML are not claimed complete.
