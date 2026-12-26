#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${MTLS_TEST_PASSWORD:-}" ]]; then
  printf 'Set and export MTLS_TEST_PASSWORD in this shell before generating certificates. Reuse it for Docker Compose.\n' >&2
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CERT_DIR="$ROOT_DIR/gateway/.secrets/mtls"
AUTH_DIR="$ROOT_DIR/authservice/.secrets/mtls"
ORDER_DIR="$ROOT_DIR/orderservice/.secrets/mtls"

mkdir -p "$CERT_DIR" "$AUTH_DIR" "$ORDER_DIR"
chmod 700 "$CERT_DIR" "$AUTH_DIR" "$ORDER_DIR"

CA_KEY="$CERT_DIR/test-ca.key"
CA_CERT="$CERT_DIR/test-ca.crt"

if [[ -e "$CA_KEY" || -e "$CA_CERT" ]]; then
  printf 'Local test CA already exists under %s; refusing to overwrite it.\n' "$CERT_DIR" >&2
  exit 1
fi

openssl req -x509 -newkey rsa:3072 -sha256 -nodes \
  -keyout "$CA_KEY" \
  -out "$CA_CERT" \
  -days 30 \
  -subj "/CN=Local Microservice Test CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"
chmod 600 "$CA_KEY"

issue_certificate() {
  local name="$1"
  local subject="$2"
  local usage="$3"
  local san="$4"
  local output_dir="$5"
  local key="$output_dir/$name.key"
  local csr="$output_dir/$name.csr"
  local cert="$output_dir/$name.crt"
  local extensions="$output_dir/$name.ext"

  mkdir -p "$output_dir"
  openssl req -new -newkey rsa:2048 -sha256 -nodes \
    -keyout "$key" \
    -out "$csr" \
    -subj "$subject"
  chmod 600 "$key"

  cat > "$extensions" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=$usage
subjectAltName=$san
EOF

  openssl x509 -req -sha256 \
    -in "$csr" \
    -CA "$CA_CERT" \
    -CAkey "$CA_KEY" \
    -CAcreateserial \
    -out "$cert" \
    -days 30 \
    -extfile "$extensions"
  rm -f "$csr" "$extensions"
}

make_pkcs12() {
  local name="$1"
  local output_dir="$2"
  local p12_name="$3"
  openssl pkcs12 -export \
    -name "$name" \
    -inkey "$output_dir/$name.key" \
    -in "$output_dir/$name.crt" \
    -certfile "$CA_CERT" \
    -out "$output_dir/$p12_name" \
    -passout env:MTLS_TEST_PASSWORD
  chmod 600 "$output_dir/$p12_name"
}

issue_certificate gateway-server "/CN=gateway" serverAuth \
  "DNS:gateway,DNS:localhost,IP:127.0.0.1,IP:10.0.2.2" "$CERT_DIR"
issue_certificate gateway-client "/CN=gateway-service" clientAuth \
  "URI:spiffe://local/gateway" "$CERT_DIR"
issue_certificate android-test-client "/CN=android-test-client" clientAuth \
  "URI:spiffe://local/android-test-client" "$CERT_DIR"
issue_certificate authservice-server "/CN=authservice" serverAuth \
  "DNS:authservice,DNS:localhost" "$AUTH_DIR"
issue_certificate orderservice-server "/CN=orderservice" serverAuth \
  "DNS:orderservice,DNS:localhost" "$ORDER_DIR"

make_pkcs12 gateway-server "$CERT_DIR" gateway-server.p12
make_pkcs12 gateway-client "$CERT_DIR" gateway-client.p12
make_pkcs12 android-test-client "$CERT_DIR" android-test-client.p12
make_pkcs12 authservice-server "$AUTH_DIR" authservice-server.p12
make_pkcs12 orderservice-server "$ORDER_DIR" orderservice-server.p12

cp "$CA_CERT" "$AUTH_DIR/test-ca.crt"
cp "$CA_CERT" "$ORDER_DIR/test-ca.crt"
for target_dir in "$CERT_DIR" "$AUTH_DIR" "$ORDER_DIR"; do
  keytool -importcert -noprompt \
    -alias local-test-ca \
    -file "$CA_CERT" \
    -keystore "$target_dir/test-ca-truststore.p12" \
    -storetype PKCS12 \
    -storepass "$MTLS_TEST_PASSWORD"
  chmod 600 "$target_dir/test-ca-truststore.p12"
done

printf 'Generated 30-day local mTLS test certificates under service .secrets/mtls directories.\n'
printf 'Do not commit or reuse these certificates in production.\n'
