## Context

The Gateway and Order Service are currently Spring Boot/Kotlin skeletons. Auth-service already issues RS256 JWTs and publishes JWKS, but its current endpoints are plain HTTP. The production-facing path is Android → Gateway → Auth/Order; Android is out of scope for this change.

The design uses distinct credentials and trust decisions at each hop:

```text
Client certificate + Gateway server certificate
Android ─────────────── mTLS ──────────────▶ Gateway
                                             │
                  Gateway client cert + Auth server cert
                                             ├──── mTLS ────▶ Auth Service
                                             │                 RS256 signing key
                                             │                 stays here only
                  Gateway client cert + Order server cert
                                             └──── mTLS ────▶ Order Service
```

## Goals / Non-Goals

**Goals:**
- Require client-certificate TLS at the public Gateway listener.
- Route login and JWKS through Gateway to Auth Service over a separate mTLS client connection.
- Validate RS256 access tokens and role claims at Gateway before protected order routes.
- Replace untrusted inbound identity headers with verified identity headers.
- Require Gateway client authentication on Order Service HTTPS and Auth Service HTTPS.
- Supply keys and certificates at runtime; include only documented, short-lived, local test certificate generation guidance.
- Define HTTP and TLS failure behavior and test it.

**Non-Goals:**
- Android client implementation or device certificate enrollment.
- Production CA operation, certificate revocation service, or automated rotation platform.
- Sharing the JWT signing key with Gateway or Order Service.
- Trusting user-supplied identity headers or allowing direct unauthenticated access to Order Service.

## Decisions

- **TLS termination and hop-by-hop mTLS:** Gateway is the Android-facing TLS server and requires a client certificate. It separately acts as a TLS client to Auth and Order, presenting a Gateway service certificate and validating each server against the configured CA trust chain. Auth and Order each present server certificates and require the Gateway client identity. Each connection is independently authenticated; an incoming client certificate is not forwarded as a substitute for the Gateway's service identity.
- **Auth and JWKS routes:** `POST /api/auth/login` and `GET /.well-known/jwks.json` are routed to Auth Service. They do not require a bearer JWT, but they are accessible only after the external mTLS handshake and are forwarded over internal mTLS. Auth's existing JSON response contracts remain unchanged.
- **JWT validation:** Protected order routes require `Authorization: Bearer`. Gateway validates RS256 signature using Auth Service JWKS, key ID (`kid`), issuer `authservice` (runtime configurable to match `AUTH_JWT_ISSUER`), expiration and required subject/roles. JWKS is fetched only over authenticated TLS, cached for a bounded interval, and refreshed on unknown `kid` at most once per request flow. No JWT private key is deployed outside Auth Service.
- **Identity propagation:** Before routing, Gateway removes inbound `X-User-Id` and `X-User-Roles`. Only after JWT validation does it set those headers from the verified `sub` and `roles` claims. Order Service accepts them only on a connection authenticated as the Gateway service certificate.
- **Role authorization:** Gateway applies route-level role policy configured for each protected operation and returns 403 when a valid token lacks the required role. Missing, invalid, expired, wrong-issuer, or unverifiable tokens receive 401.
- **Order Service enforcement:** Order Service listens on HTTPS with client authentication required, trusts only the designated service CA and verifies the caller against a runtime-configured allowlist of Gateway URI SAN identities. Multiple identities can be allowed during certificate rotation; the protected example endpoint consumes the trusted identity contract, and direct callers without an allowed Gateway certificate fail before application-level authorization.
- **Auth Service enforcement:** Auth Service listens on HTTPS for internal requests and requires a Gateway-issued client certificate whose URI SAN matches a runtime-configured allowlist. Multiple identities can be allowed during certificate rotation. Existing endpoint-level `permitAll` means no JWT is needed for login/JWKS; it does not disable the TLS client-certificate requirement.
- **Certificate provisioning:** Development certificates SHALL be generated locally by a documented script or commands and MUST NOT be committed. Use a dedicated test CA with a 30-day validity; server certificates include SANs for the names actually used: Gateway `localhost`, `127.0.0.1`, and emulator `10.0.2.2`; internal servers `gateway`, `authservice`, and `orderservice` as applicable. Client certificates include `clientAuth` EKU and service-specific identities. Production keys/certificates are provisioned out of band and never reuse test material.
- **Runtime configuration:** Server key stores, client key stores, trust stores, and passwords are mounted/injected at runtime. Image layers, source, test fixtures, and logs must not contain private keys or passwords. No TrustAll manager or hostname-verifier bypass is allowed.
- **Gateway identity rotation:** Auth and Order identify the Gateway through configured URI SAN values rather than a hard-coded subject DN. During identity rotation, configure both old and new SAN URIs, deploy the new Gateway certificate, then remove the old URI after all Gateway instances have rotated. For CA rotation, trust both CA chains during the overlap before changing leaf certificates.
- **Implementation stack:** Keep the existing Spring Cloud Gateway Server WebMVC model. Use Spring Security's JWT/resource-server validation primitives and managed outbound HTTP clients configured with the relevant key/trust material.
- **Error contract:** HTTP 401 for missing/invalid JWT and Auth Service invalid login; 403 for insufficient roles; TLS handshake failure for untrusted/missing peer certificates or hostname mismatch; 502/503 for unavailable upstreams. TLS handshake failures may occur before HTTP response headers and are surfaced as transport failures.

## Risks / Trade-offs

- **[Risk] Trusting the same CA alone may accept unintended service certificates** → **Mitigation**: Use separate service identities and verify the Gateway certificate identity at Auth/Order; constrain certificate EKU and SAN.
- **[Risk] Local certificates expire or have wrong SANs** → **Mitigation**: Document short-lived test generation, include exact local/emulator/service names, and test expiry/hostname rejection.
- **[Risk] JWKS rotation or outage can block authorization** → **Mitigation**: Cache validated keys for a bounded period, refresh once for unknown `kid`, fail closed if no valid key is available.
- **[Risk] Inbound identity headers can be spoofed** → **Mitigation**: Strip them before authentication and regenerate only from validated JWT claims.
- **[Risk] Credentials may leak over an internal cleartext hop** → **Mitigation**: Require TLS client authentication for Gateway-to-Auth and Gateway-to-Order; do not provide HTTP fallback routes.

## Migration Plan

1. Generate a local test CA and service/client identities; distribute only the required runtime key stores/trust stores locally.
2. Enable Auth Service and Order Service HTTPS with required Gateway client authentication.
3. Configure Gateway's external mTLS listener and its independent outbound mTLS clients, then add auth/JWKS and protected-order routes.
4. Verify certificate failures, routes, JWT validation, header spoofing protection, and role/error behavior with integration tests.
5. Run the stack on a private local network and execute manual end-to-end checks; do not publish the services on plaintext ports.
6. For rollback, stop the test stack and revert the Gateway/Auth/Order deployment together. Do not weaken production TLS or introduce an HTTP fallback as a rollback path.

## Open Questions

- The exact Order Service business operation and required role mapping are not yet present in the repository; the first protected endpoint and required role must be defined as a minimal test contract during implementation.
- Production CA, certificate issuance, and rotation remain deployment decisions; this change defines only local test material and runtime injection boundaries.
