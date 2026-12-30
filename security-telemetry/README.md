## Rozszerzenie M4 — analityka ML

Aktualna instrukcja po polsku: [README projektu](../README.md#telemetria-analityka-ml-i-alerty--m4). Usługa `analytics` uruchamia się przez ten sam Compose, czyta bazę kolektora tylko do odczytu i zapisuje osobną bazę ML. FastAPI udostępnia `/api/security-alerts` oraz `/api/metrics` wyłącznie dla `admin`. Pierwsza aktualizacja starej bazy może wymagać jawnej migracji pozycji odczytu (`CURSOR_MIGRATION_REQUIRED`); procedura jest w głównym README. Nie usuwaj istniejących wolumenów.

# Security and telemetry — local integration

The approved architecture is [the project architecture](../M2-architektura-i-ryzyka.md). The stack now includes Keycloak, Nginx/OAuth2-Proxy with Redis session storage, a server-side BFF bridge serving Adam's Polish Zero Trust dashboard UI (`zero_trust/static/`), the FastAPI resource server and the existing SQLite/rule collector. Existing `etapy/` notes describe the earlier preparation stage; use the architecture and this README for current configuration.

## Start

Requires Python 3.14+, Docker Desktop with Compose, and a TOTP application. From the repository root:

```sh
python -m venv .venv
# macOS/Linux
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python scripts/setup_secrets.py --directory "$HOME/ZeroTrust-sekrety"
export ZT_SECRETS_DIR="$HOME/ZeroTrust-sekrety"
docker compose -f security-telemetry/compose.yml config --quiet
docker compose -f security-telemetry/compose.yml up --build -d
docker compose -f security-telemetry/compose.yml ps
```

Windows PowerShell, after creating `.venv`:

```powershell
.\.venv\Scripts\python -m pip install -r requirements-dev.txt
.\.venv\Scripts\python scripts\setup_secrets.py --directory "$HOME\ZeroTrust-sekrety"
$env:ZT_SECRETS_DIR = "$HOME/ZeroTrust-sekrety"
docker compose -f security-telemetry/compose.yml config --quiet
docker compose -f security-telemetry/compose.yml up --build -d
```

Alternatively `security-telemetry/setup.ps1` uses `python` from your active environment and writes to Documents. Set `ZT_SECRETS_DIR` to the actual generated folder. Never reuse an earlier incomplete secrets directory: the new configuration needs server/client CAs, API and BFF certificates, a CSRF secret, and Redis credentials/configuration. Generate a separate new folder; preserve existing secrets and Keycloak data until the team has migrated them.

Trust **server-ca.crt** on the demonstration machine before browsing `https://id.localtest.me:8443/`; remove that trust after the demo. This hostname must resolve to loopback on the host. Containers resolve it to Nginx, which also listens internally on 8443. Certificates are demo-only, valid for 30 days. Reissue/restart consumers deliberately before expiry; automated rotation is deferred.

Accounts: `test-user` / `test-admin`; passwords are in `user_password` / `operator_password` in the protected secret directory. Read them locally, never include them in logs or reports. First login requires TOTP. Opening `/` in a browser (`Accept: text/html`) serves the Polish Zero Trust dashboard UI through the BFF, while non-HTML API/smoke clients continue to receive the BFF integration status as JSON.

OAuth2-Proxy may retry while Keycloak starts. Inspect `docker compose -f security-telemetry/compose.yml logs` and `ps`; treat raw IdP logs as sensitive. The only host port is the loopback gateway. Collector ingestion is no longer published to the host; Compose collects API/application logs from mounted volumes automatically. The legacy `ship-jsonl.js` remains for separately configured host-local collectors.

Existing Keycloak volumes are **not** rewritten by realm import. On an existing realm, an operator must apply audience/roles/RS256/client redirect and post-logout redirect settings deliberately. Do not remove volumes to force import. `down` stops containers and preserves named volumes.

## Restarting and missing secrets path

Set `ZT_SECRETS_DIR` to the **existing** secrets directory in every new terminal before running any Compose command, including `stop`, `down`, `logs` and `ps`. Activating a Python virtual environment does not set it. Compose parses all volume paths even when stopping services; an unset variable causes the warning `The "ZT_SECRETS_DIR" variable is not set` and the required-variable error `Set ZT_SECRETS_DIR`.

```sh
export ZT_SECRETS_DIR="$HOME/ZeroTrust-sekrety" # replace with your actual existing directory
docker compose -f security-telemetry/compose.yml config --quiet
docker compose -f security-telemetry/compose.yml up --build -d
docker compose -f security-telemetry/compose.yml ps
```

In PowerShell use `$env:ZT_SECRETS_DIR = "$HOME/ZeroTrust-sekrety"` instead of `export`. Do not rerun secret generation for an existing installation. For an optional persistent `.env` setting, path recovery and troubleshooting, see the [project startup instructions](../README.md#brak-zmiennej-zt_secrets_dir). Only perform the collector cursor migration when logs report `CURSOR_MIGRATION_REQUIRED`; the environment warning alone does not require migration.

## Operators and tests

```sh
.venv/bin/python -m unittest -v
node --test security-telemetry/telemetry/collector.test.js
node security-telemetry/telemetry/evaluate.js
docker compose -f security-telemetry/compose.yml exec -T telemetry node demo.js
docker compose -f security-telemetry/compose.yml exec -T telemetry node alerts.js
```

Central security alerts remain distinct from the fixed `ALT-001` demo resource. `evaluate.js` evaluates the existing rules; the Python analytics service adds Gaussian Naive Bayes with its own disjoint synthetic validation set. File cursors now survive restarts. Retention and durable producer delivery remain limitations. The collector has no host ingestion port; API admin-only views expose central alerts and ML metrics.

Disposable Docker smoke tests verify startup, both-role Keycloak/TOTP login, API permissions, CSRF, confirmed logout, real source collection and mTLS; the ML extension is covered by the new M4 validation report. See [validation results](../VALIDATION.md). Repeat acceptance in the team environment; expiry/recovery and UI behavior still need review. See the architecture checklist and [API handover](../READMEAPI.md).

Configuration references: [Keycloak access-token verification and JWKS](https://www.keycloak.org/securing-apps/oidc-layers), [Keycloak event logging](https://github.com/keycloak/keycloak/blob/main/docs/documentation/server_admin/topics/events/login.adoc), [OAuth2-Proxy upstream/session settings](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/). Successful Keycloak events are explicitly logged at INFO so the collector can receive them; default success-event DEBUG logging would omit them from ordinary server logs.

Sessions use [OAuth2-Proxy Redis storage](https://oauth2-proxy.github.io/oauth2-proxy/7.6.x/configuration/session_storage/) so access/refresh tokens stay server-side; only a session ticket reaches the browser. Redis is password-protected on an isolated network with no persistence; restart clears gateway sessions.

## Disposable end-to-end smoke test

Against a **fresh disposable realm only**, after starting the stack with a separate Compose project and new secrets:

```sh
.venv/bin/python scripts/smoke_stack.py --secrets-directory "$ZT_SECRETS_DIR" --disposable-realm
```

If Compose uses `security-telemetry/.env`, export `ZT_SECRETS_DIR` separately before this Python command, or pass the existing directory explicitly. Compose does not export `.env` values into your shell. An empty value or wrong directory causes a missing `server-ca.crt` error.

This enrolls TOTP for the two demo accounts and stores their test OTP secrets inside the protected secrets directory, then checks reads, permissions, CSRF and confirmed gateway/Keycloak logout. Do not run it against team accounts with existing MFA enrollment. It prints no passwords, tokens or OTP secrets. `--account test-user` or `--account test-admin` restricts the run.

For temporary troubleshooting, `ZT_OAUTH_DIAGNOSTICS=true` enables standard OAuth startup/error logs when recreating the OAuth container; request and authentication logging remain disabled. Reset it afterward and treat diagnostic logs as sensitive. The gateway uses verified ID-token profile claims (`--skip-claims-from-profile-url=true`); it does not fetch unused groups from UserInfo. API roles still come exclusively from the independently verified access token.
