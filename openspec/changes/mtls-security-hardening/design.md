## Context

The repository has a local mTLS topology with Gateway, Auth Service, Order Service, and an Android test client. It currently demonstrates TLS client authentication, JWT/JWKS, and protected API access. The next security boundary must distinguish local test credentials from deployable identities and define certificate revocation, rotation, Android release packaging, and compromise response across all components.

## Goals / Non-Goals

**Goals:**
- Require TLS 1.3 and RSA client/server certificates (minimum 2048-bit; 3072-bit preferred) for the mTLS profile.
- Validate the full certificate chain, validity, SAN, EKU, expected identity, and configured serial/fingerprint deny lists.
- Separate test Android mTLS from public consumer authentication; never ship shared static client private keys in a release APK.
- Define safe key enrollment, 30-day certificate rotation, and coordinated certificate/session/token revocation.
- Define CI checks that fail closed on release secret packaging and insecure TLS configuration.

**Non-Goals:**
- Implement CA, OCSP/CRL, certificate enrollment, revocation storage, or session revocation in this documentation-only change.
- Settle production CA vendor, user identity proofing, pin values, or enterprise device-management policy.
- Change business APIs or service code as part of this proposal/spec authoring task.

## Decisions

- **TLS and certificate profile:** Supported mTLS endpoints negotiate TLS 1.3 only. RSA is required for each mTLS client/server certificate with a modulus of at least 2048 bits; 3072 bits is the default recommendation. ECDSA P-256 may be added for interoperability but does not replace RSA support. Each endpoint validates trust path, validity period, SAN, EKU, configured peer identity, and revocation policy. Alternatives such as TLS 1.2 fallback or relying on CA-chain validation alone are rejected because they weaken the stated protocol and identity controls.
- **Android client profiles:** Debug/test may load a test PKCS12 identity whose password is entered at runtime, used only in process memory to open the keystore, and cleared after client setup. It is not injected at build time because that would place a recoverable secret in the APK. A public consumer release does not use a statically embedded client certificate; it uses platform-validated TLS, SPKI pinning with a separately provisioned backup pin, and OAuth2/JWT. Managed enterprise devices use Android KeyChain enrollment. If the app manages identity, AndroidKeyStore creates a non-exportable RSA key and submits a CSR to an enrollment service for a short-lived certificate. A shared APK-bundled key is not a production alternative.
- **Server authentication:** Android uses ordinary certificate-path, hostname, and validity verification. No TrustAll manager, permissive hostname verifier, expired-certificate override, or debug-only trust behavior may leak into release. Pin rotation keeps current and backup SPKI pins valid through a planned overlap.
- **Public-client SPKI pinning governance and environment separation:** SPKI pins live strictly in Release/production configuration and are not hardcoded into shared networking code where they would break Debug local testing against `10.0.2.2`/`localhost` and the 30-day local test CA. Before any public consumer Release ships with pinning enabled, three operational procedures must be approved: (1) generation, ownership, and custody of separately managed active and backup SPKI pins; (2) rotation sequence (ship App with backup pin → switch server key → remove old pin only after supported old clients retire); and (3) an independently authenticated emergency recovery channel (for example, a forced app update prompt) to prevent permanent lockout if a pin fails or is compromised.
- **Secret boundary:** The PKCS12 password unlocks the local private key and is never an API credential. Login username/password are separate user credentials and may be sent only in the defined login request over TLS. PKCS12 passwords, private-key bytes, full certificates, and access tokens are not written to logs. Requests containing PKCS12-password fields or headers are rejected at the API boundary; this does not prohibit the documented login password field.
- **Revocation and response:** Backend trust validation checks a centrally managed deny list by certificate SHA-256 fingerprint and serial number in addition to chain/validity checks. A compromise event blocks the identity and revokes linked sessions and tokens (including JWT identifiers) without waiting for certificate expiry. Exact deny-list distribution, consistency, and JWT revocation mechanisms remain implementation decisions and must fail closed when authoritative revocation state is unavailable.
- **Certificate rotation:** Certificates have a 30-day maximum lifetime. Rotation begins during days 20–24 using a new key alias and certificate while the old identity remains valid for a bounded overlap. Clients switch only after the new chain and identity are accepted; the old alias/certificate is removed after successful migration. Emergency compromise revocation is separate from normal overlap and immediately denies the old certificate and related sessions/tokens.
- **Build separation and CI:** Android Debug/test variants may include test-only assets; Release packaging must fail if any `.p12`/`.pfx` or private signing key is packaged and must enable R8. CI checks source/configuration and assembled release artifacts for private-key assets, credentials, TrustAll, hostname-verification bypasses, cleartext transport, and missing release shrinking. False-positive exceptions require narrowly scoped, reviewed rules and may not suppress release artifact checks.

## Risks / Trade-offs

- **[Risk] TLS 1.3 or RSA policy may not match every deployment/client** → **Mitigation**: inventory supported runtimes and certificate profiles before implementation; do not silently add protocol downgrade fallback.
- **[Risk] SPKI pinning can strand clients during key rotation** → **Mitigation**: provision and test backup pins, overlap pin sets, and document an emergency recovery channel before release.
- **[Risk] A distributed deny list may be stale or unavailable** → **Mitigation**: define propagation SLOs, fail-closed behavior for protected routes, and tests for stale/unavailable state before claiming compromise response.
- **[Risk] AndroidKeyStore hardware-backed RSA/CSR support varies by device** → **Mitigation**: test hardware capability and define a policy-compliant software-backed fallback only where enterprise policy permits it; never make the private key exportable as a convenience fallback.
- **[Risk] Static scanners can miss encoded or generated secrets** → **Mitigation**: combine source/config scans, APK/AAB inspection, and runtime tests; treat scanning as one control rather than proof of absence.

## Migration Plan

1. Confirm production client population (consumer vs managed enterprise) and certificate authority/enrollment/revocation contracts.
2. Add TLS 1.3/RSA profiles and peer validation consistently to Gateway, Auth, and Order.
3. Implement deny-list distribution and bind certificate revocation to session/JWT revocation.
4. Separate Android Debug assets from Release; add KeyChain or AndroidKeyStore enrollment and public-client TLS pin strategy as appropriate.
5. Add CI scans and negative tests before enabling Release packaging or deploying the new certificate policy.
6. Roll out trust and deny-list support before rotating certificates; use the day 20–24 overlap for routine renewal. For compromise, revoke immediately rather than waiting for overlap or expiry.
7. Rollback must not re-enable TrustAll, plaintext transport, or static release client keys; rollback may restore the prior valid certificate profile only while its credentials remain unrevoked.

## Open Questions

- Which deployed endpoints must enforce TLS 1.3 immediately, and which client/runtime versions are in scope?
- Which CA-backed mechanism is authoritative for revocation: online deny-list service, CRL, OCSP, or a layered policy?
- How are client certificate serial/fingerprint records linked to JWT `jti`, user, and active sessions for synchronized revocation?
- Is the production Android app for managed enterprise devices, public consumers, or both? This determines KeyChain versus AndroidKeyStore enrollment and whether SPKI pinning is required.
- What pin provisioning and emergency recovery channel will be used for public Android clients?
- What is the maximum acceptable deny-list propagation and session/token revocation delay?
