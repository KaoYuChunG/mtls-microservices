## Requirements

### Requirement: Authenticate users and issue access tokens
The auth service SHALL expose `POST /api/auth/login` accepting a JSON object with `username` and `password`. For valid credentials belonging to an enabled in-memory user, the service MUST return HTTP 200 with a bearer access token signed using RS256. The JWT MUST include a `kid` header, the user's stable identifier as `sub`, the user's assigned roles, and an expiration time. The response MUST include `access_token`, `token_type` set to `Bearer`, and `expires_in` in seconds.

#### Scenario: Successful login
- **WHEN** a client submits valid credentials for an enabled user
- **THEN** the service returns HTTP 200 with a bearer JWT whose signature, subject, roles, key identifier, and expiration are valid

#### Scenario: Invalid credentials
- **WHEN** a client submits an unknown username or an incorrect password
- **THEN** the service returns HTTP 401 without issuing a token or revealing which credential was incorrect

#### Scenario: Malformed login request
- **WHEN** a client submits a login request with missing or invalid required fields
- **THEN** the service returns HTTP 400 without issuing a token

### Requirement: Keep mock user credentials protected
The auth service SHALL provide the initial user records and roles from an in-memory user store. Passwords MUST be stored and compared using a password encoder, and the service MUST NOT expose passwords or password hashes through API responses or logs.

#### Scenario: Authenticate a seeded user
- **WHEN** a client submits the configured credentials for a seeded enabled user
- **THEN** the in-memory user store verifies the password and returns only the user's identifier and assigned roles to token issuance

#### Scenario: Do not disclose stored credentials
- **WHEN** login succeeds or fails
- **THEN** the response and application logs contain neither the submitted password nor the stored password hash

### Requirement: Publish public signing keys as JWKS
The auth service SHALL expose `GET /.well-known/jwks.json` returning the public RSA signing keys in a JWKS document. Each key MUST include the matching `kid`, `kty`, `use`, `alg`, and public modulus and exponent; private key parameters MUST NOT be returned. The `kid` published for a signing key MUST match the `kid` in JWTs signed by that key.

#### Scenario: Retrieve the signing key
- **WHEN** a gateway or client requests `GET /.well-known/jwks.json`
- **THEN** the service returns HTTP 200 with a valid JWKS containing the public key identified by the JWT `kid`

#### Scenario: Keep private key material private
- **WHEN** a client retrieves the JWKS document
- **THEN** the document contains no RSA private key parameters

### Requirement: Package the auth service as a container
The auth service SHALL be buildable and runnable as a Docker image. The image MUST NOT contain private signing keys, local credential files, or secret values; required secrets and signing-key configuration MUST be supplied at runtime.

#### Scenario: Build and run the service image
- **WHEN** the project Docker build is run and the resulting image is started with its runtime configuration
- **THEN** the application starts and serves the login and JWKS endpoints

#### Scenario: Exclude secrets from the image
- **WHEN** the Docker image is built
- **THEN** private signing keys and other secret-bearing local files are not copied into image layers

### Requirement: Require Gateway mTLS for internal Auth Service access
Auth Service SHALL expose its login and JWKS endpoints over HTTPS for Gateway access and MUST require a client certificate issued by the configured service CA. It MUST present a server certificate valid for the configured internal service hostname. The Auth Service MUST NOT expose these endpoints over a plaintext HTTP fallback in the production topology. Its JWT signing private key MUST remain exclusively in Auth Service.
Auth Service MUST authorize the Gateway client using one or more runtime-configured URI SAN identities, allowing multiple identities during certificate rotation; it MUST NOT depend on a hard-coded subject DN.

#### Scenario: Gateway presents a trusted service certificate
- **WHEN** the Gateway connects over HTTPS with a valid client certificate and validates the Auth Service server certificate and hostname
- **THEN** the TLS handshake succeeds and the existing login or JWKS endpoint contract is served

#### Scenario: Client without Gateway identity connects
- **WHEN** a caller omits its client certificate or presents a certificate not trusted as the Gateway service identity
- **THEN** the TLS handshake is rejected before login credentials or JWKS requests are processed

#### Scenario: Gateway identity rotates
- **WHEN** the configured identity allowlist contains both the old and new Gateway URI SANs during rotation
- **THEN** Auth Service accepts either certificate only if its chain is trusted, and accepts only the new URI SAN after the old entry is removed

#### Scenario: Preserve JWT signing-key boundary
- **WHEN** Auth Service signs a JWT and serves JWKS over the mTLS connection
- **THEN** the JWT is signed with the Auth Service private key and only public key parameters are exposed through JWKS

#### Scenario: Internal server certificate validation fails
- **WHEN** the Gateway cannot validate Auth Service's certificate chain or configured hostname
- **THEN** the Gateway rejects the connection and Auth Service receives no login credentials
