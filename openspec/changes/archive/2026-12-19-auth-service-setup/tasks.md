## 1. User Authentication and Token Issuance

- [x] 1.1 Add an in-memory user store with stable user identifiers, assigned roles, enabled status, and encoded passwords.
- [x] 1.2 Configure RSA signing-key loading for the auth service without committing private keys or secret values.
- [x] 1.3 Implement RS256 JWT issuance with a matching `kid`, subject, roles, and expiration claims.
- [x] 1.4 Implement `POST /api/auth/login` request validation and success, unauthorized, and malformed-request responses.

## 2. Public Key Discovery

- [x] 2.1 Implement `GET /.well-known/jwks.json` with public RSA key fields and a `kid` matching issued JWTs.
- [x] 2.2 Verify the JWKS response never includes private key parameters.

## 3. Container Packaging

- [x] 3.1 Add a Dockerfile that builds and runs the Spring Boot Kotlin application.
- [x] 3.2 Ensure signing keys and other secrets are supplied at runtime and excluded from image layers.

## 4. Verification

- [x] 4.1 Add unit and endpoint tests for successful login, invalid credentials, malformed requests, token claims/signature, and JWKS contents.
- [x] 4.2 Run the auth service tests and record manual checks for container startup, login, and JWKS retrieval. Manual verification: container endpoints responded; JWKS and login returned HTTP 200; issued token has matching `kid`, issuer, subject, role, and 900-second expiration.
