## Why

To establish the foundational authentication and JWT issuance service (`auth-service`) for the microservice security architecture. Since a persistent database is not yet set up, in-memory mock data will be used for user credentials and roles. Additionally, a Dockerfile is required for containerizing `auth-service`.

## What Changes

- **New Capability**: Implement `auth-service` using Spring Boot and Kotlin.
- **In-Memory User Data**: Set up hardcoded user accounts and roles in memory (e.g., admin, user) for authentication testing.
- **RSA JWT Issuance**: Generate/load RSA private/public key pairs to sign JWT tokens (`RS256` with `kid`).
- **Endpoints**:
  - POST `/api/auth/login`: Authenticate credentials and return JWT token.
  - GET `/.well-known/jwks.json`: Provide public keys for gateway/downstream verification.
- **Containerization**: Add a multi-stage or standard `Dockerfile` for `auth-service`.
- **Unit Testing**: Add JUnit 5 unit tests for token generation, claims, and authentication flow.

## Capabilities

### New Capabilities
- `auth-service`: Authentication service with in-memory data, RSA JWT issuance, JWKS endpoint, and Dockerfile packaging.

### Modified Capabilities
- None

## Impact

- `auth-service/` module implementation (Kotlin/Spring Boot).
- Container build support via `Dockerfile`.
