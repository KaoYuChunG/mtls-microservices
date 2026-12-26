## Why

The backend services are currently skeleton applications and the Android client must not bypass the production entry point by connecting directly to auth-service. Establishing an authenticated TLS boundary at the Gateway and mutually authenticated service-to-service links protects credentials, tokens, and downstream identity propagation across the intended production path.

## What Changes

- Configure the Gateway as the external HTTPS entry point and require a client certificate issued by the configured private CA.
- Route login and JWKS requests from Gateway to auth-service over mTLS, protecting credentials and signing-key discovery on the internal hop.
- Validate RS256 bearer JWTs against the auth-service JWKS for protected order routes, including signature, `kid`, issuer, and expiration.
- Remove externally supplied internal identity headers and set `X-User-Id` and `X-User-Roles` only from a successfully validated JWT.
- Configure order-service to serve HTTPS, require a Gateway client certificate, and accept identity headers only from the authenticated Gateway connection.
- Add local test-certificate generation guidance with explicit validity and SANs for `localhost` and emulator host `10.0.2.2`.
- Keep private keys, PKCS12 files, passwords, and local certificates out of source control; inject them at runtime.

## Capabilities

### New Capabilities
- `api-gateway-security`: External HTTPS/mTLS, auth/JWKS routing, JWT validation, and trusted identity propagation at the Gateway.
- `order-service-security`: HTTPS/mTLS service boundary and authorization contract for Gateway-originated identity.

### Modified Capabilities
- `auth-service`: Require mTLS for Gateway-to-auth-service access while preserving login and JWKS response contracts.

## Impact

- `gateway/`: TLS and trust configuration, Spring Security/JWT validation, routes, and tests.
- `authservice/`: HTTPS/mTLS server configuration for internal callers and certificate-free secret handling.
- `orderservice/`: HTTPS/mTLS server configuration, protected example API, identity handling, and tests.
- Local Docker/network configuration and test-certificate generation instructions; Android implementation is explicitly out of scope.
