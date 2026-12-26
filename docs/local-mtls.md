# Local mTLS certificates

Run `scripts/generate-local-mtls-certs.sh` from the repository root. Set and export `MTLS_TEST_PASSWORD` in the current shell first, then use that same shell to run Docker Compose so the runtime password matches the generated PKCS12 files:

```bash
read -r -s -p 'Local PKCS12 password: ' MTLS_TEST_PASSWORD
printf '\n'
export MTLS_TEST_PASSWORD
bash scripts/generate-local-mtls-certs.sh
```

The script creates a dedicated 30-day test CA plus service and client identities under each service's ignored `.secrets/mtls/` directory. Run it once per test CA; it refuses to overwrite an existing CA.

Generated identities:

| Identity | EKU | SAN |
| --- | --- | --- |
| Gateway server | `serverAuth` | `gateway`, `localhost`, `127.0.0.1`, `10.0.2.2` |
| Auth Service server | `serverAuth` | `authservice`, `localhost` |
| Order Service server | `serverAuth` | `orderservice`, `localhost` |
| Gateway service client | `clientAuth` | `spiffe://local/gateway` |
| Android local test client | `clientAuth` | `spiffe://local/android-test-client` |

The CA private key is created only in `gateway/.secrets/mtls/test-ca.key`. Services receive only the public CA certificate/trust store and their own runtime PKCS12 identity. Use `gateway-client.p12` only for Gateway-to-service calls and `android-test-client.p12` only for local external-client verification. The local password must be provided separately at runtime and must not be committed or logged.

Auth Service and Order Service authorize the Gateway client using its URI SAN, not its subject DN. Set `GATEWAY_CLIENT_SAN_URIS=spiffe://local/gateway` when starting Compose. During Gateway certificate rotation, configure both the old and new URI SAN identities separated by semicolons (for example, `GATEWAY_CLIENT_SAN_URIS='spiffe://local/gateway;spiffe://prod/gateway-v2'`) before deploying the new Gateway certificate. Once all Gateway instances use the new identity, remove the old URI.

These are development-only credentials; each is valid for 30 days and is not suitable for production. Production CA signing keys, service certificates, and per-client certificates must be provisioned and rotated out of band. For CA rotation, deploy trust stores containing both old and new CA certificates to Auth Service, Order Service, and Gateway before switching leaf certificates; remove the old CA only after all peers have moved to the new chain.

The local Compose topology uses an isolated `backend` network, exposes only Gateway HTTPS on host port `8445`, and keeps Auth Service (`8443`), Order Service (`8444`), and PostgreSQL private to that network. Compose reads database passwords from the root `.env` file, which is ignored by Git; `.env.example` documents the required keys without containing secrets. Set `AUTH_PASSWORD`, `MTLS_TEST_PASSWORD`, `GATEWAY_CLIENT_SAN_URIS=spiffe://local/gateway`, and `GATEWAY_INBOUND_CLIENT_SAN_URIS=spiffe://local/android-test-client` in the same shell before starting the full stack. PostgreSQL persists its data in the `revocation_data` volume and initializes the deny-list/session tables from `scripts/postgres/init.sql`. Applications connect using the restricted `revocation_app` role; `revocation_admin` is reserved for deny-list operations. The sample local passwords are for development only and must be replaced with unique strong values before sharing or production use. IntelliJ Gateway run configurations must set `GATEWAY_INBOUND_CLIENT_SAN_URIS` to the allowed client certificate URI SAN, such as `spiffe://local/android-test-client`. The auth-service JWT private key must exist at `authservice/.secrets/auth-private.pem`.

PostgreSQL is the authoritative local certificate deny-list and issued-session store. All services check the shared deny-list before protected processing; Gateway also checks each JWT's `jti` and client-certificate identity on every request. A deny-list insertion triggers revocation of the matching issued sessions and JWT IDs. To revoke by fingerprint, compute the SHA-256 digest of the DER certificate and execute the following inside the `revocationdb` container, replacing the fingerprint and reason:

```sql
INSERT INTO certificate_denylist (fingerprint_sha256, reason)
VALUES (lower('<64-character-sha256-hex>'), 'compromised client certificate');
```

To revoke by serial number instead, use the certificate serial as lowercase hexadecimal:

```sql
INSERT INTO certificate_denylist (serial_number, reason)
VALUES (lower('<certificate-serial-hex>'), 'compromised client certificate');
```

The serial number is matched against every issued session bound to that certificate serial, and the trigger writes the affected `jti` values to `revoked_jwts`. Database unavailability fails closed: Gateway/Auth/Order reject the request or token rather than bypassing revocation checks. The database is intentionally not published on a host port.

## Automated local end-to-end verification

With Auth Service, Order Service, and Gateway running locally (for example, from IntelliJ), export the PKCS12 and Auth login passwords in the terminal and run the integration check:

```bash
read -r -s -p 'PKCS12 password: ' MTLS_TEST_PASSWORD
printf '\n'
export MTLS_TEST_PASSWORD
read -r -s -p 'Auth login password: ' AUTH_PASSWORD
printf '\n'
export AUTH_PASSWORD
export AUTH_USERNAME=admin
bash scripts/test-local-mtls-e2e.sh
```

The script uses the local Android test client certificate to verify Gateway mTLS, fetches JWKS and logs in through Gateway, then sends the resulting JWT to the protected order endpoint with forged identity headers. It checks that the downstream identity matches the JWT claims. It exits non-zero if any request fails, the JWKS contains private parameters, or identity propagation differs from the token. Set `GATEWAY_BASE_URL`, `MTLS_TEST_CA_CERT`, or `MTLS_TEST_CLIENT_CERT` to override the local defaults.

For the cross-service revocation flow, start PostgreSQL and all three services, export `MTLS_TEST_PASSWORD` and `AUTH_PASSWORD` in the same shell, then run:

```bash
bash scripts/test-local-mtls-revocation.sh
```

This creates two temporary client identities, requires TLS 1.3 for the mTLS requests, logs in with one identity, and inserts that identity's fingerprint into the deny list. It verifies the linked `jti` is revoked, the denied certificate is rejected, and the JWT is rejected even when presented with the second valid client identity. The script removes its temporary database records and local certificate files when it exits. Run it only against a development/test database.

## Manual IntelliJ verification

Local end-to-end checks reported on 2026-12-21 with all three services running:

| Check | Result |
| --- | --- |
| Gateway JWKS request with the Android test client certificate | HTTP 200 |
| Gateway login request | HTTP 200 |
| Protected order request with a valid token | HTTP 200 |
| Gateway JWKS request without a client certificate | Rejected with a TLS 1.3 `certificate_required` alert; no HTTP response |
| Gateway request with an untrusted client certificate | Rejected during TLS handshake; curl exit 56 and no HTTP response |
| Gateway request using a hostname absent from its server certificate SANs | Rejected by curl certificate verification; exit 60 |
| Gateway request using an unrelated CA to verify its server certificate | Rejected by curl certificate verification; exit 60 |
| Protected order request with a malformed bearer token | HTTP 401 |
| Protected order request with an expired previously valid token | HTTP 401 |
| Protected order request with forged identity headers and a valid ADMIN token | HTTP 200; response retained `userId: admin` and `roles: ["ADMIN"]` |
| Protected order request with a valid USER-role token | HTTP 403 |

## Manual Android emulator verification

This verifies only the local Debug/test client, not production enrollment or certificate renewal. Start the emulator and ensure PostgreSQL, Auth Service, Order Service, and Gateway are running. The emulator reaches a host-published Gateway through `10.0.2.2`; use port `8445` and the matching URL `https://10.0.2.2:8445` (the local Gateway server certificate includes this IP SAN).

From the repository root, install the already-built Debug APK and launch it:

```bash
cd ordermtls
adb devices
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell monkey -p com.example.ordermtls 1
```

In the app:

1. Set **Backend HTTPS URL** to `https://10.0.2.2:8445`.
2. Enter username `admin`, the local Auth login password (`AUTH_PASSWORD` from the root `.env`), and the local PKCS12 password (`MTLS_TEST_PASSWORD` used to generate the Debug certificate).
3. Tap **Login over mTLS**. Expect an authenticated identity with the configured `ADMIN` role. Confirm the PKCS12 password field clears after tapping.
4. Tap **Call protected API**. Expect a successful protected response (`authorized`).
5. Tap **Logout**. Expect `Unauthenticated`; the protected API button should no longer be available.
6. Repeat with an incorrect Auth login password. The app must not enter the authenticated state or permit a protected request.
7. In the Debug-only **Use untrusted CA (negative test)** option, retry login. Expect a TLS/certificate failure and no authenticated state. Turn the option off to restore the normal local test CA.
8. In the Debug-only **Omit client certificate (negative test)** option, retry login. Expect a TLS/handshake failure and no authenticated state. Turn the option off afterward.
9. A successful login fetches and verifies JWKS before showing the authenticated state. To verify a protected-request HTTP 401, temporarily start Auth Service with a short-lived token, log in, wait for the token to expire, and call the protected API:

   ```bash
   AUTH_JWT_EXPIRATION_SECONDS=10 docker compose up -d --force-recreate authservice
   ```

   Wait 12 seconds after a successful login before tapping **Call protected API**. Expect `Unauthenticated` after the 401. Restore the normal token lifetime and restart Auth Service:

   ```bash
   docker compose up -d --force-recreate authservice
   ```

10. To verify HTTP 403, run Auth Service with a non-admin role, log in, and call the protected API:

   ```bash
   AUTH_USER_ROLE=USER docker compose up -d --force-recreate authservice
   ```

   Expect **Insufficient permissions** while the app remains authenticated. Restore the local ADMIN role afterward:

   ```bash
   AUTH_USER_ROLE=ADMIN docker compose up -d --force-recreate authservice
   ```

The untrusted-CA option is available only in Debug and selects the deliberately unrelated `invalid-ca.crt` test asset; it is not present in Release UI. Server-certificate rejection (including invalid dates, weak RSA/EKU, and hostname mismatch) is covered by Android JVM tests. Production KeyChain/AndroidKeyStore enrollment, certificate renewal, and public-client pin rotation are not implemented or testable in this local-only build.

Record the emulator model/API level and the observed login, protected-request, logout, and invalid-login outcomes before marking the Android manual-verification task complete. Do not include either password in screenshots or logs.

Manual local Debug verification reported on 2026-12-24 and 2026-12-25: the user completed the initial five scenarios successfully (valid login and protected request, PKCS12 password field clearing, invalid login password rejection, invalid PKCS12 password rejection, and logout). The Debug-only untrusted-CA and omitted-client-certificate negative tests both displayed TLS/handshake failures as expected. The normal-CA flow authenticated `admin` with the `ADMIN` role, fetched and validated JWKS, and returned `authorized` from the protected API. The user subsequently confirmed an expired-token protected request returned HTTP 401 and a non-admin protected request returned HTTP 403 for insufficient permissions. Emulator model/API level was not recorded. Production identity enrollment, certificate renewal, or pin rotation are not verified.

## Production boundary and operations

The current Android client and certificates are for local testing only. Production CA issuance, device enrollment, certificate renewal, and public-client SPKI pins are not configured. Do not use the local CA, PKCS12 identities, or local passwords in a production deployment.

Before enabling production mTLS, select the client population and an approved identity path (managed-device KeyChain or a non-exportable AndroidKeyStore key with CSR-based issuance), then define the production CA, per-identity SAN/EKU profile, trust-store rollout, and ownership of deny-list operations. Production client certificates must be short-lived (maximum 30 days). Start renewal during days 20–24 with a new key; retain the current identity for a bounded overlap, switch only after the new identity successfully authenticates, and remove the old identity only after that confirmation. A failed issuance or validation must leave the old identity intact. Compromise revocation overrides any overlap: deny the fingerprint or serial in PostgreSQL immediately, revoke associated sessions/JWTs through the trigger, and issue a replacement identity. If the authoritative database is unavailable, protected requests fail closed.

Public consumer releases additionally require platform TLS validation, OAuth2/JWT, and two separately managed SPKI pins: the active pin and a backup for the next server key. Keep SPKI pin configuration strictly in Release/production build configuration—never hardcoded into shared code where it would interfere with Debug local testing (`10.0.2.2`, `localhost`, and the 30-day local test CA). Before shipping a public consumer release, approve and document these three operational procedures:

1. **Active + Backup SPKI pin generation and storage:** Derive SHA-256 SPKI pins from the active server key and a separately generated backup server key pair; define owner responsibility and store backup private keys and pin records securely outside source control or APK secrets.
2. **Rotation sequence:** Ship the app containing both active and backup pins → switch the server key/certificate while both pins remain valid → remove the old pin only after supported old client versions have retired.
3. **Emergency recovery channel:** Establish an independently authenticated recovery channel (such as a forced app update prompt) so users are not permanently locked out if a pin is compromised, lost, or misconfigured.

That recovery channel has not been selected yet; therefore, do not ship a public consumer release until pin ownership/custody, rotation timing, and emergency recovery are approved and tested.
