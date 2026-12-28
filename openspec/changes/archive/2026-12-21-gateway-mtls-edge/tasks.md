## 1. Local Certificate and Runtime Configuration

- [x] 1.1 Document local-only test CA and certificate generation with a 30-day validity, appropriate `serverAuth`/`clientAuth` EKUs, and required host/service SANs.
- [x] 1.2 Add ignore rules and runtime configuration for Gateway, Auth Service, and Order Service key stores, trust stores, and passwords; verify no secrets enter source control or image layers.
- [x] 1.3 Define local service hostnames, HTTPS ports, and an isolated service network for Gateway-to-Auth and Gateway-to-Order traffic.

## 2. Secure Auth Service Internal Endpoint

- [x] 2.1 Configure Auth Service HTTPS with a runtime-mounted server certificate and require a trusted Gateway client certificate.
- [x] 2.2 Verify existing login and JWKS endpoint contracts remain unchanged over mTLS and are unavailable over plaintext in the production topology.
- [x] 2.3 Add tests for trusted Gateway access, missing/untrusted client certificates, and signing-key/JWKS boundary preservation.

## 3. Secure Order Service

- [x] 3.1 Configure Order Service HTTPS with a runtime-mounted server certificate and require the designated Gateway client identity.
- [x] 3.2 Implement a minimal protected order endpoint that consumes `X-User-Id` and `X-User-Roles` only from an authenticated Gateway connection.
- [x] 3.3 Add authorization and integration tests for missing identity, insufficient roles, invalid client certificates, and valid Gateway calls.

## 4. Gateway Edge and Routing

- [x] 4.1 Configure the public Gateway HTTPS listener to require a client certificate and validate the client CA and certificate identity.
- [x] 4.2 Configure outbound mTLS clients for Auth Service and Order Service with server chain and hostname validation.
- [x] 4.3 Route login and JWKS requests to Auth Service over mTLS without requiring a bearer token or allowing HTTP upstreams.
- [x] 4.4 Validate RS256 bearer JWTs for protected order routes against authenticated JWKS, including `kid`, issuer, expiration, subject, and role.
- [x] 4.5 Strip client-supplied identity headers and set `X-User-Id`/`X-User-Roles` only from verified JWT claims.
- [x] 4.6 Add route, error-contract, and security tests for 401, 403, upstream TLS failures, and unavailable services.

## 5. End-to-End Verification

- [x] 5.1 Add an integration test covering Gateway mTLS login, JWKS retrieval, JWT validation, identity propagation, and an authorized Order Service call.
- [x] 5.2 Verify negative cases: no/untrusted client certificate, invalid server certificate/hostname, invalid/expired JWT, forged identity headers, and insufficient role.
- [x] 5.3 Run unit and integration tests for all changed backend services.
- [x] 5.4 Start the local secured topology and record manual checks for successful and rejected TLS, login, JWKS, and protected order requests.
