## ADDED Requirements

### Requirement: Establish mutually authenticated backend connections
The Android app SHALL configure OkHttp with a trust manager containing the test private-CA certificate and a key manager containing the Android test client certificate and private key. The app MUST verify server certificate chains and hostnames. The app MUST NOT use a TrustAll trust manager or disable hostname verification.

#### Scenario: Valid mTLS handshake
- **WHEN** the app connects to a configured backend host using a valid private-CA certificate and valid Android client certificate
- **THEN** the TLS handshake succeeds and the request reaches the backend

#### Scenario: Untrusted server or hostname
- **WHEN** the backend certificate is not signed by the trusted private CA or does not match the requested hostname
- **THEN** the app rejects the connection and reports a certificate or TLS-specific error

#### Scenario: Missing or rejected client certificate
- **WHEN** the Android client has no usable client certificate or presents a certificate rejected by the backend
- **THEN** the app reports the TLS handshake failure and does not proceed with user authentication

### Requirement: Authenticate users through the mTLS connection
The app SHALL submit `username` and `password` to `POST /api/auth/login` over the mutually authenticated connection. Valid login responses SHALL contain `access_token`, `token_type`, and `expires_in`; invalid credentials SHALL map to an unauthenticated UI state.

#### Scenario: Successful login
- **WHEN** valid credentials are submitted over a valid mTLS connection
- **THEN** the app receives HTTP 200 and validates the bearer response before setting the UI authenticated state

#### Scenario: Invalid credentials
- **WHEN** credentials are rejected with HTTP 401
- **THEN** the app clears authenticated state and displays an invalid-login error

#### Scenario: Login request validation failure
- **WHEN** the app submits missing or blank credentials
- **THEN** the app rejects the request locally or maps HTTP 400 to a validation error without sending a bearer token

### Requirement: Protect JWT private key material
The Android app SHALL NOT contain or access the auth-service RSA private key or the private-CA signing key. It SHALL contain only public trust material and, for test configuration, the app's own client certificate/private-key pair.

#### Scenario: Test asset packaging
- **WHEN** the app is built for local testing
- **THEN** the `.p12` and private-CA certificate remain outside normal source-control or public secret configuration and the p12 password is not hardcoded or logged

#### Scenario: JWT validation key lookup
- **WHEN** the app validates a login token
- **THEN** it uses public JWKS key material and does not attempt to load or embed an auth-service RSA private key

### Requirement: Validate RSA-signed JWT responses
The app SHALL validate a login JWT as RS256 by matching its `kid` to the configured public JWKS key, verifying its signature, issuer, subject, roles, issued-at, and expiration. A token that fails any required check SHALL NOT establish authenticated state.

#### Scenario: Valid token
- **WHEN** the login token signature and claims pass validation
- **THEN** the app sets an authenticated user state with the stable subject and roles

#### Scenario: Unknown key or invalid signature
- **WHEN** the token `kid` is absent or unknown or its signature does not verify
- **THEN** the app rejects the token and reports an authentication validation error

#### Scenario: Expired or incorrect issuer
- **WHEN** the token expiration is in the past or issuer does not match configuration
- **THEN** the app rejects the token and does not expose protected UI state

### Requirement: Access protected APIs with bearer identity
The app SHALL add `Authorization: Bearer <access-token>` to protected API requests. It MUST NOT add or accept externally controlled internal identity headers.

#### Scenario: Authorized protected request
- **WHEN** a valid non-expired token is available and the user is authorized
- **THEN** the app sends the bearer token over mTLS and renders the protected response

#### Scenario: Forbidden protected request
- **WHEN** the backend returns HTTP 403
- **THEN** the app displays an insufficient-permissions state without clearing an otherwise valid login

### Requirement: Separate MVVM UI and security operations
The app SHALL place network and certificate operations in Repositories, state coordination in ViewModels, and presentation only in Compose UI. ViewModels SHALL expose loading, authenticated, unauthenticated, and error states rather than Android HTTP or TLS implementation objects.

#### Scenario: Login state transition
- **WHEN** login starts, succeeds, or fails
- **THEN** the UI observes a stable state transition for loading, authenticated, unauthenticated, or error

#### Scenario: Protected API state transition
- **WHEN** a protected request starts, succeeds, is unauthorized, is forbidden, or encounters TLS/network failure
- **THEN** the ViewModel exposes the corresponding UI state without exposing secrets or credential data
