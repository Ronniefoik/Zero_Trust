#!/bin/sh
set -eu
mkdir -p /opt/keycloak/data/import
cp -f /config/realm.json /opt/keycloak/data/import/zero-trust-realm.json
export KC_BOOTSTRAP_ADMIN_USERNAME=bootstrap-admin
export KC_BOOTSTRAP_ADMIN_PASSWORD="$(cat /run/secrets/admin_password)"
export ZT_CLIENT_SECRET="$(cat /run/secrets/client_secret)"
export ZT_USER_PASSWORD="$(cat /run/secrets/user_password)"
export ZT_ADMIN_PASSWORD="$(cat /run/secrets/operator_password)"
exec /opt/keycloak/bin/kc.sh "$@"
