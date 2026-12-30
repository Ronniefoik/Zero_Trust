# Integrated FastAPI API — Ronnie's handover

The integrated API lives in `zero_trust/`; `local_api.py` is retained as a separate legacy standalone demo. The [architecture](M2-architektura-i-ryzyka.md) is the source of truth for approved contracts and the [stack README](security-telemetry/README.md) contains Docker startup.

## Setup and verification

Python 3.14+:

```sh
python -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m unittest -v
```

On Windows use `.venv\Scripts\python` instead. Tests bind ephemeral loopback ports for real HTTPS JWKS and mTLS checks. No external Keycloak is needed for these tests; RSA-signed fixtures exercise the verifier. Actual Keycloak integration was also smoke-tested in a disposable Docker realm; see [validation results](VALIDATION.md).

## API contract

| Method/path | Role | Response |
|---|---|---|
| `GET /healthz` | No JWT; requires mTLS | `{"status":"ok","service":"local-business-api"}` |
| `GET /api/telemetry` | `user` or `admin` | `items`: id, stan, segment, last_check |
| `GET /api/alerts` | `user` or `admin` | `items`: id, severity, summary, status |
| `POST /api/alerts/ALT-001/ack` | `admin` | `{"id":"ALT-001","status":"potwierdzony"}` |

Missing/bad JWT: 401. Valid identity without permission: 403. Unknown alert: 404. Errors use `{"error":"..."}`. `GET /openapi.json` provides typed response schemas on the private mTLS listener; interactive docs are disabled. The demo has one in-memory alert, initially `otwarty`; restart resets it. One worker only. Collector-generated alerts are a separate operator resource.

No local password endpoint is enabled in the integrated service. `X-Authenticated-User` and `X-Authenticated-Role` never grant access. Identity comes from an independently verified Bearer access token, not an ID token.

## Centralne alerty i metryki ML

- `GET /api/security-alerts`: tylko `admin`; `items` zawiera do 100 najnowszych centralnych alertów `rule:`/`ml:`. Pola: `id`, `timestamp`, `source`, `detector`, `subject`, `description`, `severity`, `status`, `score`, `features`, `model_version`. Dla reguł ostatnie trzy pola mają wartość `null`. Alerty są tylko do odczytu; potwierdzanie nadal dotyczy wyłącznie `ALT-001`.
- `GET /api/metrics`: tylko `admin`; `detection_quality` zawiera macierz pomyłek i metryki na danych syntetycznych, a `analysis` — czas aktualizacji, ostatnie ID, zaległość, liczbę zdarzeń punktowanych i pominiętych. `event_counts` grupuje zdarzenia według usługi.
- Zwykły użytkownik otrzymuje 403, niepoprawny token 401, a niedostępna lub nieaktualizowana analityka 503 (`analytics_unavailable`). Obie ścieżki są dostępne przez BFF bez przekazywania tokena do przeglądarki.
- `COLLECTOR_DB` i `ANALYTICS_DB` wskazują bazy montowane tylko do odczytu. `API_TELEMETRY_FILE` wskazuje plik syntetycznej telemetrii; domyślnie `datasets/telemetry.json`. Błąd pliku telemetrii powoduje 503 (`local_telemetry_unavailable`).

Opis danych i migracji: [README — M4](README.md#telemetria-analityka-ml-i-alerty--m4).

## Configuration and TLS

| Variable | Meaning |
|---|---|
| `OIDC_ISSUER` | Exact canonical Keycloak realm URL; default `https://id.localtest.me:8443/realms/zero-trust` |
| `OIDC_AUDIENCE` | Required API audience; default `zero-trust-api` |
| `OIDC_JWKS_URL` | Trusted HTTPS signing-key endpoint; Compose uses `https://keycloak:8443/realms/zero-trust/protocol/openid-connect/certs` |
| `OIDC_CA_FILE` | CA certificate used to verify JWKS HTTPS |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | API server certificate/key, with service-name SAN |
| `TLS_CLIENT_CA` | Separate CA allowed to issue BFF client certificates |
| `API_BIND_HOST`, `API_PORT` | Bind address/port; Compose uses private `0.0.0.0:8443` |
| `API_AUDIT_FILE` | JSONL output; Compose uses `/logs/api.jsonl` |

Start through `python -m zero_trust.serve`. It refuses to start without TLS material and requires a client certificate. It disables Uvicorn proxy-header trust so audit peer addresses are actual peers. Do not expose a bare ASGI development listener as the deployed API.

Only BFF receives `bff.key`; API receives the client CA certificate, never its private key. The server CA signs both API and Keycloak/gateway certificates; the client CA signs only the BFF client. Host directory protections and individual read-only mounts are described in the architecture.

## Adam: browser/BFF integration

The Polish Zero Trust dashboard (`zero_trust/static/index.html`, `styles.css`, `app.js`, `favicon.svg`) is served directly from `zero_trust/bff.py` on the same origin, with no direct browser-to-API path and no tokens exposed to the browser:

- `GET /` performs `Accept` content negotiation: browsers requesting `text/html` / `application/xhtml+xml` receive the dashboard HTML, whereas automated clients (`scripts/smoke_stack.py` using default `Accept: */*` or `Accept: application/json`) continue to receive the JSON BFF status payload.
- Static assets are exposed only through explicit allowlisted routes (`/static/styles.css`, `/static/app.js`, `/static/favicon.svg`) with strict security headers (`Content-Security-Policy` with `default-src 'self'` and no `'unsafe-inline'`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) and parameter-free `AuditLog` templates.

Security and interaction flow implemented by the UI:

1. OAuth2-Proxy handles Keycloak redirects and the Secure/HttpOnly session ticket; access/refresh tokens stay in the private Redis session store.
2. Fetches `GET /session` using `credentials: "same-origin"` and stores `csrf_token` exclusively in a private JS closure variable in RAM (never in `localStorage`, `sessionStorage`, or non-HttpOnly cookies). The response sets an HttpOnly CSRF cookie; no token from Keycloak is returned.
3. Fetches `GET /api/telemetry`, `GET /api/alerts`, `GET /api/security-alerts`, and `GET /api/metrics` with `credentials: "same-origin"` and renders all API fields strictly through DOM APIs / `textContent` (no `innerHTML`). View access level (`user` vs `admin`) is inferred solely from FastAPI responses without decoding JWTs.
4. Keeps the **„Potwierdź alert ALT-001”** action clickable for both roles using `POST /api/alerts/ALT-001/ack` with `X-CSRF-Token` and `credentials: "same-origin"` (`200` updates status to `potwierdzony` for `admin`; `403 insufficient_scope` renders the Zero Trust access-denial banner for `user`).
5. Handles `401` and gateway session redirects as expired five-minute sessions with a relogin prompt; distinguishes `403 csrf_failed` (performing one automatic `GET /session` refresh retry) from `403 insufficient_scope` (rendering the restricted admin-zone card on M4 endpoints); surfaces `502 api_unavailable` and `503 local_telemetry_unavailable` / `analytics_unavailable` per section without blocking working panels.
6. Logs out via `POST /logout` with `X-CSRF-Token` and `credentials: "same-origin"`, verifies that `result.redirect_url` starts with `/oauth2/sign_out?`, clears the in-memory CSRF token, and navigates via `window.location.assign(result.redirect_url)`.

The BFF forwards only explicit API routes and never forwards browser Authorization/cookies to FastAPI. It sets the Bearer token from the sanitized gateway header, sends the trusted correlation ID and client IP, and uses its client certificate. Its TLS client validates the API certificate and never follows upstream redirects. Its own startup needs `BFF_CSRF_SECRET_FILE`, `API_CA_FILE`, `API_CLIENT_CERT`, `API_CLIENT_KEY`; Compose supplies these.

Gateway-only sign-out does not instantly revoke JWTs already issued. Access tokens can remain valid until their five-minute expiry. Do not claim immediate global revocation.

## Fabian and Adrian: acceptance

Automated Python tests cover the JWT/role/CSRF/TLS boundaries and Compose topology. Run Node collector tests as described in the stack README. Repeat the architecture's runtime checklist in the team environment and capture safe evidence; the disposable local run is recorded in VALIDATION.md. Negative token tests should use a valid BFF client certificate to reach the API; otherwise TLS rejection occurs before JWT validation.

Generate startup secrets in a new protected external directory. Existing realm volumes need deliberate migration of client/claim/logout settings. Never commit secrets, disable certificate validation, delete volumes for re-import, or publish the API port to simplify a test.

---

# Legacy standalone API (separate demonstration)

The following instructions apply only to `local_api.py`, its local HMAC sessions and `audytor`/`operator` roles. Its `trusted_gateway` mode is not used by the integrated Keycloak/FastAPI deployment.

# Lokalny API dla Zero Trust

Mały, działający komponent po stronie sieci lokalnej. API uruchamia się tylko na `127.0.0.1`, wymaga HTTPS, sprawdza krótką sesję i uprawnienia do każdej operacji oraz zapisuje zdarzenia audytowe w formacie JSON Lines.

## Co demonstruje

- **Dwie role:** `audytor` odczytuje telemetrię i alerty; `operator` może dodatkowo potwierdzać alerty.
- **Least privilege:** uprawnienia wynikają z mapy ról w API. Poprawnie zalogowany audytor otrzyma `403` przy próbie potwierdzenia alertu.
- **Segmentację:** domyślny nasłuch to loopback, a lista CIDR dopuszcza wyłącznie `127.0.0.1` i `::1`. API nie otwiera portu na interfejsie publicznym.
- **Szyfrowany kanał:** TLS 1.2 lub nowszy. Tryb integracyjny z bramą wymaga dodatkowo mTLS.
- **Obsługę sekretów:** klucz sesji powstaje losowo przy starcie skryptu demonstracyjnego; hasła są pytane interaktywnie i zapisywane wyłącznie jako skróty scrypt. Klucz i dane lokalne są wykluczone z repozytorium.
- **Kontrolę sesji:** token HMAC ma 10 minut ważności, a wylogowanie unieważnia go natychmiast w działającym procesie.
- **Logi i alert:** zdarzenia trafiają jako JSON do `logs/audit.jsonl` i na standardowe wyjście. Trzy błędne logowania z jednego adresu w ciągu minuty tworzą zdarzenie `login_anomaly`; pięć prób blokuje kolejne logowania na czas okna.

## Uruchomienie demonstracji w Windows

Wymagane: Python 3.10+. Projekt nie wymaga dodatkowych pakietów Pythona. Do automatycznego utworzenia certyfikatu potrzebny jest PowerShell 7+; alternatywnie można przygotować certyfikat przez OpenSSL.

1. Otwórz PowerShell w tym katalogu.
2. Uruchom `.\start_demo.ps1`. Przy pierwszym uruchomieniu skrypt tworzy lokalny certyfikat i poprosi o ustawienie dwóch haseł.
3. Pozostaw to okno z API uruchomionym. W drugim oknie PowerShell, w tym samym katalogu, wykonaj scenariusze z poniższej tabeli.

| Polecenie | Konto | Oczekiwany wynik |
| --- | --- | --- |
| `python demo_client.py read` | audytor lub operator | `200`, telemetria lokalna |
| `python demo_client.py deny-ack` | audytor | `403`, `insufficient_scope` |
| `python demo_client.py ack` | operator | `200`, alert `ALT-001` potwierdzony |
| `python demo_client.py logout` | dowolne | `200`, sesja zamknięta |

Jeśli masz OpenSSL zamiast PowerShell 7, przygotuj certyfikat przed uruchomieniem skryptu:

```powershell
New-Item -ItemType Directory -Force tls | Out-Null
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout tls/dev-key.pem -out tls/dev-cert.pem -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

Klient ufa wyłącznie certyfikatowi utworzonemu dla lokalnego demo i nie wyświetla tokenu. Nie wpisuj prawdziwych haseł firmowych.

## Sprawdzenia automatyczne

Uruchom w katalogu projektu:

```powershell
python -m unittest -v
```

Zestaw sprawdza skróty haseł, podpis/wygaśnięcie/unieważnianie sesji, różnicę uprawnień ról, listę sieci oraz alert po serii błędnych logowań.

## Integracja z bramą OIDC i tunelem

Samodzielne logowanie lokalne służy do demonstracji. W wariancie hybrydowym brama OIDC powinna usuwać nagłówki tożsamości dostarczone przez klienta, po uwierzytelnieniu ustawiać `X-Authenticated-User` i `X-Authenticated-Role` oraz łączyć się z API przez prywatny segment/tunel. Uruchomienie API w tym trybie:

```powershell
$env:AUTH_MODE = 'trusted_gateway'
$env:API_BIND_HOST = '10.42.0.2'                 # adres interfejsu prywatnego/tunelu
$env:API_ALLOWED_NETWORKS = '10.42.0.1/32'       # adres bramy, bez sieci użytkowników
$env:TRUSTED_GATEWAY_NETWORKS = '10.42.0.1/32'
$env:TLS_CLIENT_CA = 'C:\certyfikaty\gateway-ca.pem'
$env:TLS_CERT_FILE = 'C:\certyfikaty\api-cert.pem'
$env:TLS_KEY_FILE = 'C:\sekrety\api-key.pem'
python local_api.py serve
```

W tym trybie Python wymaga certyfikatu klienta bramy (mTLS); endpoint lokalnego logowania jest wyłączony. Certyfikat serwera musi mieć adres IP z `API_BIND_HOST` w SAN. Brama powinna ograniczyć ruch wychodzący do `10.42.0.2:8443`, nie publikować lokalnego API do Internetu i kierować zdarzenia z `logs/audit.jsonl`/stdout do centralnego kolektora. W środowisku produkcyjnym klucze, CA, konta oraz konfigurację sieci należy dostarczyć przez firmowy menedżer sekretów i PKI.

Alert `login_anomaly` jest sygnałem z korelacji zdarzeń regułą progową; kolektor może łączyć go z logami bramy/OIDC i zasilać projektowy detektor ML. Certyfikat samopodpisany z `generate_dev_certificate.ps1` jest przeznaczony tylko do loopback demo.
