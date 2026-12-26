## Context

The `ordermtls` Android project is a new Compose scaffold. The target architecture must connect to the private-CA gateway and auth/order services while preserving two separate trust boundaries:

- mTLS proves the TLS client and server identities.
- RSA-signed JWTs prove the authenticated user and roles.

The app SHALL use test client and server certificates for local/emulator validation. No CA private key or auth-service RSA private key SHALL be shipped to Android.

## Goals / Non-Goals

**Goals:**
- Implement MVVM with Compose, ViewModel, Repository, API, and security configuration layers.
- Build an OkHttp client whose trust store contains the private CA and whose key manager contains the Android client certificate.
- Verify server certificate chains and hostnames normally. Support only explicitly configured test hosts such as `10.0.2.2` or `localhost`.
- Authenticate through `POST /api/auth/login` over mTLS and store the bearer token in memory or Android Keystore-backed storage.
- Verify login response JWT claims and signature using public JWKS material before exposing authenticated UI state.
- Send the bearer token to protected APIs and render 401/403/TLS/network failures distinctly.
- Add unit tests for ViewModel and security behavior and manual emulator/device tests.

**Non-Goals:**
- Shipping a production enrollment system or dynamic per-device certificate issuance.
- Bundling the private CA key, auth-service private key, or shared production secrets.
- Replacing Gateway JWT validation or trusting server-generated internal identity headers in the app.
- Offline persistence or refresh-token implementation.

## Decisions

- **MVVM and dependency boundaries:** Compose SHALL only observe immutable UI state. ViewModels SHALL coordinate Repositories and expose `Loading`, `Authenticated`, `Unauthenticated`, and `Error` states. Repositories SHALL own API and credential operations.
- **mTLS transport:** OkHttp SHALL receive an `SSLContext` built from Android's `KeyStore`/PKCS12 key manager and a trust manager loading the private-CA certificate. No TrustAll `X509TrustManager` or hostname-verifier bypass SHALL be added.
- **Client identity material:** Test-only `.p12` SHALL contain only the Android test client certificate, private key, and certificate chain needed for the handshake. The `.p12` password SHALL be provided as a build-time local property or runtime configuration, never source defaults or logs.
- **JWT verification:** Login SHALL accept only a syntactically valid RS256 JWT with a matching JWKS `kid`, valid issuer, subject, expiration, issued-at, and roles. The app SHALL verify the signature against the public JWKS key before setting authenticated state.
- **JWKS source:** JWKS SHALL be fetched over the same mutually authenticated backend channel and cached only for the configured session, with a bounded refresh policy. It SHALL not be accepted from an untrusted or unauthenticated HTTP endpoint.
- **Protected API:** Requests SHALL add `Authorization: Bearer <access-token>` and SHALL not add or override internal identity headers.
- **Error handling:** TLS handshake, certificate, and hostname failures SHALL map to a TLS-specific error. HTTP 400 maps to validation, 401 to session invalid/unauthenticated, 403 to insufficient role, and transport failures to a retryable network error.
- **Network model:** Retrofit may provide typed HTTP contracts while OkHttp owns TLS configuration. A JSON converter SHALL avoid leaking secrets in models or logs.

## Risks / Trade-offs

- **[Risk] A fixed test `.p12` could be copied or reused** → **Mitigation**: It is test-only, excluded from source control, and production SHALL use unique device/client identity enrollment.
- **[Risk] Pinning a specific CA or key can break rotation** → **Mitigation**: Start with a pinned test private-CA trust store and define an explicit JWKS/key-rotation refresh path.
- **[Risk] Android assets can be extracted** → **Mitigation**: Never bundle the CA private key or auth-service RSA private key. Treat a test client private key as sensitive local test material.
- **[Risk] Valid TLS alone does not prove user authorization** → **Mitigation**: Require independent JWT signature, claims, issuer, and expiration verification.
- **[Risk] Emulator certificates can fail host verification** → **Mitigation**: Include `10.0.2.2` and localhost only in the test server certificate SAN and use exact configured hosts.
