> Aktualizacja z 12.12.2026: analitykę ML i centralne endpointy zweryfikowano osobno w [raporcie M4](VALIDATION-M4.md). Poniżej pozostaje historyczny raport podstawowej integracji z 11.12.2026.

# Local implementation validation — 11 December 2026

This records a disposable local run, not acceptance of the team's eventual deployment. Test project: `zt-ronnie-smoke`, separate generated secrets and volumes, Docker Desktop engine 29.9.3. No existing team realm or volumes were modified. Temporary diagnostics were disabled in the final fresh-realm run.

## Automated tests

- `python -m unittest -v`: **17 passed**, including the original six standalone tests. New coverage: real RSA signatures, HTTPS JWKS caching/rotation/cooldown and outage rejection, issuer/audience/expiry/subject/nbf failures, both roles, forged headers, safe audit correlation, BFF CSRF/token forwarding/logout contract, live mTLS rejection and secret setup safeguards.
- `node --test security-telemetry/telemetry/collector.test.js`: **7 passed**, including API/BFF collection directly from mounted JSONL files and a generated failure-burst alert.
- `node security-telemetry/telemetry/evaluate.js`: existing synthetic cases remain TP=4, FP=1, TN=4, FN=1; precision/recall/F1 approximately 0.80. This is rule evaluation on ten synthetic cases, not real-world ML accuracy.
- Compose configuration validation, `pip check`, and `git diff --check`: passed.

## Real Docker / Keycloak smoke test

`smoke_stack.py` ran against a fresh imported realm with actual Keycloak 26.8.2 and OAuth2-Proxy 7.15.6, Redis-backed sessions, Nginx, BFF, FastAPI and the collector.

| Scenario | Observed result |
|---|---|
| `test-user` and `test-admin` login | OIDC Code + PKCE, password and real TOTP enrollment completed |
| Reads for both roles | Telemetry and alert lists returned 200 |
| User acknowledges `ALT-001` | 403 |
| Admin acknowledges `ALT-001` | 200 |
| POST without CSRF header | 403 |
| Logout | Gateway session removed; Keycloak logout confirmed; next login required credentials |
| API without client certificate | TLS handshake rejected |
| API with BFF client certificate | Health request succeeded |
| Invalid Bearer token over valid mTLS | 401 |
| API host exposure | No published host port |
| Gateway-network direct connection to API's actual IP | Connection failed |
| Central telemetry | Real `idp`, `proxy`, `application` and `api` records present |
| Correlation | Six API requests had matching proxy and application request IDs |
| Operator alert | `failure_burst` recorded in the collector |
| Source log review | Four source logs checked against generated passwords/shared secrets/OTP secrets and JWT patterns; none found |

Only aggregate results are retained here. Credentials, cookies, tokens, OTP seeds, raw logs and temporary filesystem paths are omitted. The disposable test containers/volumes and generated secrets are removed after validation; Docker Desktop remains available for the user's next run.

## Remaining team acceptance

- Adam's dashboard UI and its loading, expiry, 401/403 and logout interactions.
- Measure actual five-minute expiry, refresh/session limits, account recovery and operator procedures in the team environment.
- Recheck invalid/untrusted certificates and token failures against the team deployment; automated local tests already exercise these rejection paths.
- Windows PowerShell/ACL startup and certificate trust steps; this run used macOS/Linux Docker containers.
- Review certificate renewal, log retention/deduplication/rotation and resilience. API alert state is deliberately in memory and resets on restart.
- Real cloud-to-local networking, durable application data and trained ML remain later work.
