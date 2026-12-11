# Zero Trust for a hybrid application

The approved MVP is a **security dashboard** with **Keycloak authentication**, a **FastAPI API**, two roles and centralized rule-based security telemetry. Start with **local Docker**; a real cloud-to-local deployment is a later milestone.

- [Architecture, trust boundaries, contracts and acceptance checklist](M2-architektura-i-ryzyka.md)
- [API and frontend integration handover](READMEAPI.md)
- [Docker startup, secrets and telemetry](security-telemetry/README.md)

## Current implementation

The repository contains the Keycloak realm and MFA configuration, Nginx/OAuth2-Proxy, a server-side BFF bridge with CSRF protection, the JWT-validating FastAPI service, private mTLS configuration, audit collection and rule alerts. The standalone Python demo remains available separately.

The API uses synthetic telemetry and a fixed alert; alert acknowledgement resets on restart. The browser-facing dashboard UI still belongs to Adam. A disposable Docker smoke test verified real Keycloak/TOTP login, both-role API behavior, CSRF, mTLS and logout; see [validation](VALIDATION.md). Team-environment acceptance and UI verification remain. No trained ML model is included.

## Responsibility split

| Owner | Responsibility | Completion evidence |
|---|---|---|
| Ronnie — developer/architect | Architecture, shared API/token/log contracts, FastAPI authorization, private API/mTLS with Sebastian | Real Keycloak tokens accepted/rejected correctly, private API connection and repeatable API tests |
| Sebastian — security/telemetry | Keycloak, MFA, gateway, certificates, log normalization and anomaly analysis | Real login, four sources in central logs and an operator-visible alert |
| Fabian — testing | Both-role tests, token failures, bypass tests and evidence | Repeatable end-to-end scenarios and safe reports |
| Adam — frontend | Dashboard using the supplied BFF, session/CSRF/logout integration, 401/403 UI | User/admin views and clear access-denied behavior |
| Adrian — integration/CI | Shared Compose environment, pipeline, startup guide and final report | Repeatable startup plus integrated checks |

## Fixed integration decisions

Keycloak realm `zero-trust`; roles `user` and `admin`; audience `zero-trust-api`; RS256 access tokens with a `roles` array. Read telemetry and alerts with either role; acknowledge an alert with `admin`. API paths are `/api/telemetry`, `/api/alerts`, `/api/alerts/{id}/ack`.

OAuth2-Proxy owns login and the browser session. The BFF keeps access tokens server-side and forwards them over mTLS. FastAPI verifies tokens independently. Only the gateway is published, on loopback. Logs use UTC timestamps and correlation IDs without credentials or full tokens.
