#!/bin/sh
set -eu
export OAUTH2_PROXY_CLIENT_SECRET="$(cat /run/secrets/client_secret)"
export OAUTH2_PROXY_COOKIE_SECRET="$(cat /run/secrets/cookie_secret)"
exec /bin/oauth2-proxy --provider=oidc --client-id=zero-trust-gateway \
  --oidc-issuer-url=https://id.localtest.me:8443/realms/zero-trust \
  --provider-ca-file=/run/secrets/tls.crt \
  --redirect-url=https://id.localtest.me:8443/oauth2/callback \
  --http-address=0.0.0.0:4180 --reverse-proxy=true --code-challenge-method=S256 \
  --scope='openid email profile' --email-domain='*' --upstream=http://telemetry:8080/ \
  --pass-access-token=true --skip-auth-strip-headers=true \
  --cookie-name=__Host-zt --cookie-secure=true --cookie-httponly=true \
  --cookie-samesite=lax --cookie-expire=5m --cookie-refresh=0 \
  --request-logging=false --auth-logging=false --standard-logging=false
