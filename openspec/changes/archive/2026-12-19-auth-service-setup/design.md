## Context

`auth-service` is the foundational authentication service in our microservices security architecture. Currently, no database is set up, so we will use in-memory mock user data. It is responsible for generating RSA-signed JWTs (`RS256` with `kid`) and exposing public keys via `/.well-known/jwks.json`.

## Goals / Non-Goals

**Goals:**
- Implement `auth-service` using Spring Boot and Kotlin.
- Provide in-memory user repository with mock users (e.g., admin, user) and roles.
- Generate RSA key pair on startup or load them securely, signing JWT tokens with `RS256`.
- Provide POST `/api/auth/login` endpoint for authentication and returning JWT.
- Provide GET `/.well-known/jwks.json` endpoint for public keys.
- Provide a `Dockerfile` to containerize `auth-service`.
- Include JUnit 5 unit tests verifying token issuance and authentication.

**Non-Goals:**
- Persistent database integration (relational DB, JPA, Flyway) - deferred to later changes.
- Integration with external OAuth2 providers (Google, GitHub, etc.).

## Decisions

- **In-Memory User Store**: Use `ConcurrentHashMap` or a static service bean containing pre-configured users with encoded passwords (or plain mock matching for simplicity) to support testing without a DB.
- **RSA Key Management**: Generate a dynamic RSA key pair on startup or use a static test key pair for consistent token verification.
- **Spring Security & JWT**: Use JJWT or Spring Security OAuth2 jose libraries to construct and sign JWT with `RS256` and `kid`.

## Risks / Trade-offs

- **[Risk] In-memory user data resets on restart** → **[Mitigation]** Acceptable for initial development/testing phase before DB integration.
- **[Risk] Key management security** → **[Mitigation]** Ensure private key never leaves `auth-service` memory or configuration bounds.
