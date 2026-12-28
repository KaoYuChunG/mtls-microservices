#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
GATEWAY_BASE_URL="${GATEWAY_BASE_URL:-https://localhost:8445}"
CA_CERT="${MTLS_TEST_CA_CERT:-$ROOT_DIR/gateway/.secrets/mtls/test-ca.crt}"
CLIENT_CERT="${MTLS_TEST_CLIENT_CERT:-$ROOT_DIR/gateway/.secrets/mtls/android-test-client.p12}"
AUTH_USERNAME="${AUTH_USERNAME:-admin}"

: "${MTLS_TEST_PASSWORD:?Export MTLS_TEST_PASSWORD before running this test}"
: "${AUTH_PASSWORD:?Export AUTH_PASSWORD before running this test}"

if [[ ! -r "$CA_CERT" ]]; then
  printf 'CA certificate is not readable: %s\n' "$CA_CERT" >&2
  exit 1
fi
if [[ ! -r "$CLIENT_CERT" ]]; then
  printf 'Client certificate is not readable: %s\n' "$CLIENT_CERT" >&2
  exit 1
fi

curl_mtls() {
  curl --silent --show-error --cacert "$CA_CERT" \
    --cert-type P12 --cert "$CLIENT_CERT" --pass "$MTLS_TEST_PASSWORD" \
    "$@"
}

curl_expect_200() {
  local label="$1"
  shift
  local response status

  response=$("$@" --write-out $'\n%{http_code}')
  status="${response##*$'\n'}"
  if [[ "$status" != "200" ]]; then
    printf '%s expected HTTP 200, received HTTP %s\n' "$label" "$status" >&2
    return 1
  fi
  printf '%s\n' "${response%$'\n'*}"
}

JWKS_BODY="$(curl_expect_200 'JWKS' curl_mtls \
  "$GATEWAY_BASE_URL/.well-known/jwks.json")"
printf '%s' "$JWKS_BODY" | python3 -c '
import json, sys
document = json.load(sys.stdin)
keys = document.get("keys")
assert isinstance(keys, list) and keys, "JWKS has no keys"
private_parameters = {"d", "p", "q", "dp", "dq", "qi", "oth"}
assert not any(private_parameters.intersection(key) for key in keys), "JWKS exposes private key parameters"
'
printf 'PASS: Gateway mTLS JWKS retrieval\n'

LOGIN_JSON="$(
  AUTH_USERNAME="$AUTH_USERNAME" AUTH_PASSWORD="$AUTH_PASSWORD" \
    python3 -c 'import json, os; print(json.dumps({"username": os.environ["AUTH_USERNAME"], "password": os.environ["AUTH_PASSWORD"]}))'
)"
LOGIN_BODY="$(
  printf '%s' "$LOGIN_JSON" \
    | curl_expect_200 'Login' curl_mtls \
        --header 'Content-Type: application/json' \
        --data-binary @- \
        "$GATEWAY_BASE_URL/api/auth/login"
)"
TOKEN="$(printf '%s' "$LOGIN_BODY" | python3 -c '
import json, sys
token = json.load(sys.stdin).get("access_token")
assert isinstance(token, str) and token.count(".") == 2, "Login response has no JWT access_token"
print(token)
')"
printf 'PASS: Login through Gateway\n'

ORDER_BODY="$(curl_expect_200 'Protected order' curl_mtls \
  --header "Authorization: Bearer $TOKEN" \
  --header 'X-User-Id: forged' \
  --header 'X-User-Roles: USER' \
  "$GATEWAY_BASE_URL/api/orders/protected")"

printf '%s\n%s\n' "$TOKEN" "$ORDER_BODY" | python3 -c '
import base64, json, sys
token, response_body = sys.stdin.read().splitlines()
payload = token.split(".")[1]
payload += "=" * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))
response = json.loads(response_body)
roles = claims.get("roles")
assert isinstance(roles, list) and "ADMIN" in roles, "Login token lacks the ADMIN role required by this test"
assert response.get("status") == "authorized", "Order Service did not authorize the request"
assert response.get("userId") == claims.get("sub"), "Downstream user ID differs from the verified JWT subject"
assert response.get("roles") == roles, "Downstream roles differ from the verified JWT roles"
assert response.get("userId") != "forged", "Client-supplied user ID was trusted"
assert "USER" not in response.get("roles", []), "Client-supplied roles were trusted"
'
printf 'PASS: JWT validation, identity propagation, and authorized Order Service call\n'
