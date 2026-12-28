## Why

The current local mTLS flow proves service and test-client identities, but it does not define a complete production boundary for certificate provisioning, revocation, rotation, Android release packaging, or compromise response. A shared security contract is needed before expanding the test setup into controlled-device or public-client deployments.

## What Changes

- Define TLS 1.3 as the required protocol for supported mTLS endpoints and require RSA certificates with at least 2048-bit keys (3072-bit recommended); certificate validation includes chain, validity, SAN, EKU, and configured identity.
- Require backend client-certificate checks to support SHA-256 fingerprint and serial-number deny lists, with certificate rejection and associated session/token revocation on compromise.
- Require Android to validate server chains, hostname, and validity using standard platform verification; prohibit TrustAll and hostname-verifier bypasses. Public consumer apps use standard TLS with SPKI pinning and a backup pin plus OAuth2/JWT, not a statically bundled client certificate.
- Keep test PKCS12 material confined to Debug/test builds. Request its password at runtime, use it only in memory to unlock the private key, and never package or send it to a service.
- Prohibit private keys, certificate passwords, tokens, and full certificate material in source control, APIs, logs, or release APKs. Release builds must exclude static `.p12`/`.pfx` assets and enable R8.
- Specify managed-device KeyChain enrollment or non-exportable AndroidKeyStore RSA keys with CSR-based short-lived certificate issuance for app-managed identities.
- Define 30-day certificate rotation with an overlap beginning on days 20–24, and a compromise response that blocks certificates and revokes related sessions/tokens without waiting for expiry.
- Add static CI checks and positive/negative integration and build verification for these controls.

## Capabilities

### New Capabilities
- `mtls-security`: Cross-service and Android mTLS protocol, certificate lifecycle, secret-handling, release-boundary, revocation, and verification requirements.

### Modified Capabilities

None. This capability establishes a consolidated cross-project security contract without changing the existing service API contracts.

## Impact

- Affects `gateway/`, `authservice/`, `orderservice/`, `ordermtls/`, local certificate tooling, CI workflows, and security test documentation.
- May require TLS connector/client configuration, certificate issuance and revocation integration, Android build variants and key enrollment, and new CI scanning/build checks.
- No business code or runtime configuration is changed by this proposal; implementation is a later OpenSpec apply step.
