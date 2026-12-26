## ADDED Requirements

### Requirement: Require mutual TLS at the public Gateway
The Gateway SHALL expose public APIs only over HTTPS and MUST require a client certificate chaining to the configured client CA. It MUST present a server certificate valid for the requested host and MUST NOT allow TrustAll or hostname-validation bypasses. TLS certificates and passwords MUST be supplied at runtime and MUST NOT be committed.

#### Scenario: Trusted client connects
- **WHEN** a client connects using HTTPS, a valid Gateway hostname, and a client certificate trusted by the configured CA
- **THEN** the TLS handshake succeeds and the request may be processed by route policy

#### Scenario: Client certificate is missing or untrusted
- **WHEN** a client omits a client certificate or presents one not trusted by the configured CA
- **THEN** the TLS handshake is rejected before the request reaches an application route

#### Scenario: Server certificate or hostname is invalid
- **WHEN** a client cannot validate the Gateway certificate chain or the requested host is absent from its SANs
- **THEN** the client rejects the connection and no API response is trusted

### Requirement: Route login and JWKS to Auth Service using mTLS
The Gateway SHALL route `POST /api/auth/login` and `GET /.well-known/jwks.json` to Auth Service over HTTPS using a Gateway client certificate. The Gateway MUST validate the Auth Service certificate chain and hostname. It MUST preserve the login and JWKS response contracts and MUST NOT forward these requests over plaintext HTTP.

#### Scenario: Login is forwarded securely
- **WHEN** a client with a valid Gateway mTLS connection submits a login request
- **THEN** the Gateway forwards the request over mTLS and relays Auth Service's login response status and JSON contract

#### Scenario: JWKS is retrieved securely
- **WHEN** a client with a valid Gateway mTLS connection requests the JWKS endpoint
- **THEN** the Gateway retrieves JWKS from Auth Service over mTLS and returns the public key set without private key material

#### Scenario: Auth Service TLS identity fails validation
- **WHEN** Auth Service presents an untrusted, expired, or hostname-mismatched certificate
- **THEN** the Gateway refuses the upstream connection and returns an upstream-unavailable error without exposing credentials or TLS secrets

### Requirement: Validate bearer JWTs for protected order routes
The Gateway SHALL require a bearer JWT on protected order routes and validate its RS256 signature using Auth Service JWKS, `kid`, configured issuer, expiration, subject, and required roles. JWKS MUST be fetched over authenticated TLS, cached for a bounded period, and refreshed at most once when a token references an unknown `kid`. The Gateway MUST fail closed if a token cannot be validated.

#### Scenario: Valid token authorizes a protected request
- **WHEN** a protected request contains a valid RS256 JWT with a trusted `kid`, correct issuer, unexpired time, subject, and required role
- **THEN** the Gateway authorizes routing to Order Service

#### Scenario: Missing, malformed, expired, or invalid JWT
- **WHEN** a protected request has no bearer token or a token fails signature, issuer, expiration, subject, or key validation
- **THEN** the Gateway returns HTTP 401 and does not call Order Service

#### Scenario: Valid token lacks required role
- **WHEN** a valid JWT does not contain a role required by the protected route
- **THEN** the Gateway returns HTTP 403 and does not call Order Service

#### Scenario: JWKS cannot validate a token
- **WHEN** the JWKS endpoint is unavailable and no cached key can validate the token
- **THEN** the Gateway fails closed and returns an upstream authentication error without routing the request

### Requirement: Propagate only verified user identity
For protected routes, the Gateway MUST remove incoming `X-User-Id` and `X-User-Roles` values before routing and set these headers only from the successfully validated JWT `sub` and `roles` claims. It MUST NOT trust client-supplied identity headers.

#### Scenario: Spoofed identity headers are submitted
- **WHEN** a client sends its own `X-User-Id` or `X-User-Roles` with a valid bearer JWT
- **THEN** the Gateway overwrites them with values derived from the verified token

#### Scenario: Invalid JWT carries forged identity headers
- **WHEN** a request with forged identity headers has an invalid or absent JWT
- **THEN** the Gateway returns HTTP 401 and sends no identity headers to Order Service

### Requirement: Call Order Service using mTLS
The Gateway SHALL call Order Service over HTTPS using a Gateway client certificate and MUST validate the Order Service certificate chain and hostname. The Gateway MUST NOT use plaintext fallback, TrustAll, or hostname-verifier bypasses.

#### Scenario: Trusted Order Service is available
- **WHEN** the Gateway calls an Order Service presenting a valid certificate for its configured service hostname
- **THEN** the mTLS connection succeeds and the request is forwarded

#### Scenario: Order Service certificate cannot be trusted
- **WHEN** Order Service presents an invalid, untrusted, or hostname-mismatched certificate
- **THEN** the Gateway aborts the upstream request and returns HTTP 502 or 503

### Requirement: Return consistent Gateway authentication errors
The Gateway SHALL return HTTP 401 for missing or invalid user authentication, HTTP 403 for insufficient role authorization, and HTTP 502 or 503 when a required upstream is unavailable or fails TLS verification. It MUST NOT include credentials, tokens, private keys, or password material in error bodies or logs.

#### Scenario: Unauthorized request
- **WHEN** a request requires a bearer token and authentication fails
- **THEN** the Gateway returns HTTP 401 with a response that does not disclose credentials or token contents

#### Scenario: Forbidden request
- **WHEN** authentication succeeds but role authorization fails
- **THEN** the Gateway returns HTTP 403 without forwarding the request downstream

#### Scenario: Upstream security connection fails
- **WHEN** a required upstream cannot be reached securely
- **THEN** the Gateway returns HTTP 502 or 503 and does not log secrets
