## 1. Android and Dependency Setup

- [x] 1.1 Add Android dependencies for OkHttp/Retrofit, Kotlin JSON serialization, coroutines, lifecycle, JWT verification, and Compose ViewModel support.
- [x] 1.2 Create package structure for data, repository, security, and presentation layers.
- [x] 1.3 Add test-only certificate asset directories and ignore `.p12`, private keys, CA signing keys, and password files.

## 2. Mutual TLS Configuration

- [x] 2.1 Implement loading of the private-CA certificate into a trust manager.
- [x] 2.2 Implement loading of the Android test client certificate and private key from PKCS12.
- [x] 2.3 Build and configure OkHttp with an SSLContext, standard hostname verification, and a read timeout.
- [x] 2.4 Map handshake and certificate failures into typed network/TLS error states.

## 3. RSA and JWT Authentication

- [x] 3.1 Implement JWKS retrieval over the mutually authenticated connection.
- [x] 3.2 Implement RS256 signature verification and validation for kid, issuer, subject, roles, issued-at, and expiration.
- [x] 3.3 Implement login repository and secure in-memory or Keystore-backed token storage.
- [x] 3.4 Implement bearer authorization for protected API requests without forwarding internal identity headers.

## 4. MVVM and Compose Flow

- [x] 4.1 Replace the scaffold UI with login and protected-response states.
- [x] 4.2 Implement a login ViewModel with loading, authenticated, unauthenticated, and error states.
- [x] 4.3 Implement protected API ViewModel and repository flows for 401, 403, TLS, and network failures.
- [x] 4.4 Ensure credentials and secret token material are not logged or exposed in UI models.

## 5. Verification

- [x] 5.1 Add unit tests for mTLS configuration, JWT claims/signature validation, login, bearer requests, and ViewModel state transitions.
- [x] 5.2 Run Android unit tests and confirm the build is green.
- [x] 5.3 Perform emulator/device manual tests for valid TLS, invalid CA, missing/rejected client certificate, login, JWKS, 401, 403, and protected API access.
