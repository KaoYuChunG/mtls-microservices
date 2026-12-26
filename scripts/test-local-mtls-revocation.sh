#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

: "${MTLS_TEST_PASSWORD:?Export MTLS_TEST_PASSWORD before running this test}"
: "${AUTH_PASSWORD:?Export AUTH_PASSWORD before running this test}"

BASE_URL="${GATEWAY_BASE_URL:-https://localhost:8445}"
CERT_DIR="$ROOT_DIR/gateway/.secrets/mtls"
CA_CERT="$CERT_DIR/test-ca.crt"
CA_KEY="$CERT_DIR/test-ca.key"
TEMP_DIR="$(mktemp -d)"
CLIENT_A_P12="$TEMP_DIR/client-a.p12"
CLIENT_B_P12="$TEMP_DIR/client-b.p12"
FINGERPRINT=""
TOKEN_JTI=""
DENYLIST_INSERTED=false

psql_admin() {
  docker compose exec -T revocationdb \
    psql -X -qAt -v ON_ERROR_STOP=1 -U revocation_admin -d revocation "$@"
}

cleanup() {
  local result=$?
  trap - EXIT
  if [[ "$DENYLIST_INSERTED" == true ]]; then
    if ! psql_admin -c \
      "DELETE FROM certificate_denylist WHERE fingerprint_sha256 = '$FINGERPRINT' AND reason = 'integration test revocation';
       DELETE FROM revoked_jwts WHERE jti = '$TOKEN_JTI';
       DELETE FROM issued_sessions WHERE jti = '$TOKEN_JTI';" >/dev/null; then
      printf 'Failed to clean up temporary mTLS revocation test records.\n' >&2
    fi
  fi
  rm -rf -- "$TEMP_DIR"
  return "$result"
}
trap cleanup EXIT

if [[ ! -r "$CA_CERT" || ! -r "$CA_KEY" ]]; then
  printf 'Local test CA is missing; generate local mTLS certificates first.\n' >&2
  exit 1
fi

issue_client_certificate() {
  local name="$1"
  local key="$TEMP_DIR/$name.key"
  local csr="$TEMP_DIR/$name.csr"
  local certificate="$TEMP_DIR/$name.crt"
  local extensions="$TEMP_DIR/$name.ext"
  local serial

  openssl req -new -newkey rsa:2048 -sha256 -nodes \
    -keyout "$key" -out "$csr" -subj "/CN=$name"
  cat > "$extensions" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectAltName=URI:spiffe://local/android-test-client
EOF
  serial="0x01$(openssl rand -hex 15)"
  openssl x509 -req -sha256 -in "$csr" -CA "$CA_CERT" -CAkey "$CA_KEY" \
    -set_serial "$serial" -out "$certificate" -days 2 -extfile "$extensions"
  openssl pkcs12 -export -name "$name" -inkey "$key" -in "$certificate" \
    -certfile "$CA_CERT" -out "$TEMP_DIR/$name.p12" \
    -passout env:MTLS_TEST_PASSWORD
  rm -f -- "$key" "$csr" "$extensions"
}

request_with_cert() {
  local client_p12="$1"
  shift
  curl --silent --show-error \
    --cacert "$CA_CERT" --cert-type P12 --cert "$client_p12" \
    --pass "$MTLS_TEST_PASSWORD" "$@"
}

set_response() {
  local response="$1"
  HTTP_STATUS="${response##*$'\n'}"
  HTTP_BODY="${response%$'\n'*}"
}

issue_client_certificate client-a
issue_client_certificate client-b
CLIENT_A_P12="$TEMP_DIR/client-a.p12"
CLIENT_B_P12="$TEMP_DIR/client-b.p12"

FINGERPRINT="$(
  openssl x509 -in "$TEMP_DIR/client-a.crt" -noout -fingerprint -sha256 2>/dev/null \
    | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]'
)"
SERIAL="$(
  openssl x509 -in "$TEMP_DIR/client-a.crt" -noout -serial \
    | cut -d= -f2 | tr '[:upper:]' '[:lower:]' | sed 's/^0*//'
)"

if [[ ! "$FINGERPRINT" =~ ^[0-9a-f]{64}$ || ! "$SERIAL" =~ ^[0-9a-f]+$ ]]; then
  printf 'Could not derive the temporary client certificate identity.\n' >&2
  exit 1
fi

AUTH_USERNAME="${AUTH_USERNAME:-admin}"
LAST_STATUS="no response"
GATEWAY_CURL_ERROR="$TEMP_DIR/gateway-curl.err"
for attempt in {1..60}; do
  if response="$(
    request_with_cert "$CLIENT_B_P12" --output /dev/null --write-out $'\n%{http_code}' \
      "$BASE_URL/.well-known/jwks.json" 2>"$GATEWAY_CURL_ERROR"
  )"; then
    LAST_STATUS="${response##*$'\n'}"
    if [[ "$LAST_STATUS" == "200" ]]; then
      break
    fi
  else
    LAST_STATUS="connection or TLS error"
  fi
  if [[ "$attempt" == "60" ]]; then
    printf 'Gateway did not become ready for the TLS 1.3 mTLS integration test (last status: %s).\n' \
      "$LAST_STATUS" >&2
    if [[ -s "$GATEWAY_CURL_ERROR" ]]; then
      cat "$GATEWAY_CURL_ERROR" >&2
    fi
    exit 1
  fi
  sleep 2
done

response="$(
  request_with_cert "$CLIENT_A_P12" --write-out $'\n%{http_code}' \
    "$BASE_URL/.well-known/jwks.json"
)"
set_response "$response"
if [[ "$HTTP_STATUS" != "200" ]]; then
  printf 'Expected TLS 1.3 mTLS JWKS request to return HTTP 200; received %s.\n' "$HTTP_STATUS" >&2
  exit 1
fi

LOGIN_JSON="$(
  AUTH_USERNAME="$AUTH_USERNAME" AUTH_PASSWORD="$AUTH_PASSWORD" \
    python3 -c 'import json, os; print(json.dumps({"username": os.environ["AUTH_USERNAME"], "password": os.environ["AUTH_PASSWORD"]}))'
)"
response="$(
  printf '%s' "$LOGIN_JSON" \
    | request_with_cert "$CLIENT_A_P12" --header 'Content-Type: application/json' \
        --data-binary @- --write-out $'\n%{http_code}' "$BASE_URL/api/auth/login"
)"
set_response "$response"
if [[ "$HTTP_STATUS" != "200" ]]; then
  printf 'Expected mTLS login to return HTTP 200; received %s.\n' "$HTTP_STATUS" >&2
  exit 1
fi

TOKEN="$(
  printf '%s' "$HTTP_BODY" \
    | python3 -c 'import json, sys; value=json.load(sys.stdin).get("access_token"); assert isinstance(value, str) and value.count(".") == 2; print(value)'
)"
TOKEN_JTI="$(
  printf '%s' "$TOKEN" \
    | python3 -c 'import base64, json, sys; token=sys.stdin.read().strip(); part=token.split(".")[1]; part += "=" * (-len(part) % 4); print(json.loads(base64.urlsafe_b64decode(part))["jti"])'
)"
if [[ ! "$TOKEN_JTI" =~ ^[0-9a-fA-F-]{36}$ ]]; then
  printf 'Login token did not contain a valid JWT identifier.\n' >&2
  exit 1
fi

printf '%s' "$TOKEN" \
  | EXPECTED_FINGERPRINT="$FINGERPRINT" EXPECTED_SERIAL="$SERIAL" python3 -c '
import base64, json, os, sys
token = sys.stdin.read().strip()
payload = token.split(".")[1]
payload += "=" * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))
assert claims["client_cert_sha256"] == os.environ["EXPECTED_FINGERPRINT"]
assert claims["client_cert_serial"] == os.environ["EXPECTED_SERIAL"]
'

ISSUED_COUNT="$(
  psql_admin -c \
    "SELECT count(*) FROM issued_sessions WHERE jti = '$TOKEN_JTI' AND certificate_fingerprint_sha256 = '$FINGERPRINT' AND certificate_serial_number = '$SERIAL';"
)"
if [[ "$ISSUED_COUNT" != "1" ]]; then
  printf 'Auth Service did not persist the JWT-to-certificate session link.\n' >&2
  exit 1
fi

psql_admin -c \
  "INSERT INTO certificate_denylist (fingerprint_sha256, reason) VALUES ('$FINGERPRINT', 'integration test revocation');" \
  >/dev/null
DENYLIST_INSERTED=true

LINKED_REVOCATION="$(
  psql_admin -c \
    "SELECT CASE WHEN s.revoked_at IS NOT NULL AND r.jti IS NOT NULL THEN 'revoked' ELSE 'missing' END FROM issued_sessions s LEFT JOIN revoked_jwts r ON r.jti = s.jti WHERE s.jti = '$TOKEN_JTI';"
)"
if [[ "$LINKED_REVOCATION" != "revoked" ]]; then
  printf 'Certificate deny-list insertion did not revoke its linked JWT session.\n' >&2
  exit 1
fi

response="$(
  request_with_cert "$CLIENT_B_P12" --output /dev/null --write-out $'\n%{http_code}' \
    "$BASE_URL/.well-known/jwks.json"
)"
set_response "$response"
if [[ "$HTTP_STATUS" != "200" ]]; then
  printf 'Expected the non-revoked client certificate to remain accepted with HTTP 200; received %s.\n' \
    "$HTTP_STATUS" >&2
  exit 1
fi

response="$(
  request_with_cert "$CLIENT_A_P12" --output /dev/null --write-out $'\n%{http_code}' \
    "$BASE_URL/.well-known/jwks.json"
)"
set_response "$response"
if [[ "$HTTP_STATUS" != "401" && "$HTTP_STATUS" != "403" ]]; then
  printf 'Expected the deny-listed client certificate to be rejected with HTTP 401 or 403; received %s.\n' \
    "$HTTP_STATUS" >&2
  exit 1
fi

AUTH_HEADER_FILE="$TEMP_DIR/jwt-header.curl"
printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" > "$AUTH_HEADER_FILE"
chmod 600 "$AUTH_HEADER_FILE"
response="$(
  request_with_cert "$CLIENT_B_P12" --config "$AUTH_HEADER_FILE" \
    --write-out $'\n%{http_code}' "$BASE_URL/api/orders/protected"
)"
set_response "$response"
if [[ "$HTTP_STATUS" != "401" ]]; then
  printf 'Expected the revoked JWT to be rejected with HTTP 401; received %s.\n' "$HTTP_STATUS" >&2
  exit 1
fi

printf 'PASS: TLS 1.3 mTLS, certificate deny-list enforcement, and linked JWT revocation\n'
