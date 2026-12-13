#!/bin/sh
set -eu
export OAUTH2_PROXY_CLIENT_SECRET="$(cat /run/secrets/client_secret)"
export OAUTH2_PROXY_COOKIE_SECRET="$(cat /run/secrets/cookie_secret)"
export OAUTH2_PROXY_REDIS_PASSWORD="$(cat /run/secrets/redis_password)"
exec /bin/oauth2-proxy --provider=oidc --client-id=zero-trust-gateway \
  --oidc-issuer-url=https://id.localtest.me:8443/realms/zero-trust \
  --provider-ca-file=/run/secrets/server-ca.crt \
  --redirect-url=https://id.localtest.me:8443/oauth2/callback \
  --http-address=0.0.0.0:4180 --reverse-proxy=true --code-challenge-method=S256 \
  --scope='openid email profile' --email-domain='*' --upstream=http://bff:8080/ \
  --whitelist-domain=id.localtest.me:8443 \
  --session-store-type=redis --redis-connection-url=redis://redis:6379/0 \
  --pass-access-token=true --skip-auth-strip-headers=true \
  --skip-claims-from-profile-url=true \
  --cookie-name=__Host-zt --cookie-secure=true --cookie-httponly=true \
  --cookie-samesite=lax --cookie-expire=5m --cookie-refresh=0 \
  --request-logging=false --auth-logging=false --standard-logging="${ZT_OAUTH_DIAGNOSTICS:-false}"
