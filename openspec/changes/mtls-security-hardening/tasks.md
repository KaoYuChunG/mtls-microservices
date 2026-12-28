## 1. Gateway and Backend TLS Policy

- [x] 1.1 Configure Gateway, Auth Service, and Order Service TLS listeners/clients to negotiate TLS 1.3 only, without plaintext or protocol-downgrade fallback.
- [x] 1.2 Enforce RSA certificates with at least 2048-bit keys (3072-bit preferred) and validate trust chain, validity, SAN, EKU, and expected peer identity at every mTLS boundary.
- [x] 1.3 Add backend tests for valid mutual RSA authentication and rejection of weak keys, wrong SAN/EKU, expired/not-yet-valid certificates, untrusted chains, and protocol downgrade.

## 2. Certificate Deny Lists and Session Revocation

- [x] 2.1 Define and implement PostgreSQL-backed SHA-256 fingerprint and certificate serial-number deny-list ingestion and distribution for Gateway, Auth Service, and Order Service.
- [x] 2.2 Reject deny-listed certificates before protected request processing and fail closed when PostgreSQL revocation state cannot be checked.
- [x] 2.3 Bind verified Gateway client certificate identity to user/session and JWT `jti`; revoke active sessions and affected JWTs through the PostgreSQL deny-list trigger.
- [x] 2.4 Add tests for fingerprint and serial matches, deny-list propagation, PostgreSQL outage, and session/JWT revocation without waiting for certificate expiry.

## 3. Certificate Provisioning and Rotation

- [ ] 3.1 Define a production certificate profile and issuance process for 30-day certificates with RSA keys, SAN/EKU constraints, and per-identity records.
- [ ] 3.2 Implement day 20–24 renewal using a new alias/key, bounded overlap, successful-new-identity confirmation, and safe removal of the old alias.
- [ ] 3.3 Add rotation tests for success without downtime, failed issuance/validation preserving the old identity, and emergency compromise revocation overriding overlap.

## 4. Android Identity and Server Verification

- [x] 4.1 Separate Android Debug/test and Release source sets so only Debug/test can load local test `.p12` material.
- [x] 4.2 Accept Debug/test PKCS12 passwords through runtime input, clear the UI value and mutable character buffer after client setup, and never inject the password into the APK.
- [ ] 4.3 Implement the approved production identity path: managed-device KeyChain enrollment or non-exportable AndroidKeyStore RSA key generation with CSR-based short-lived certificate issuance.
- [ ] 4.4 For public consumer builds, use platform TLS validation plus current and backup SPKI pins and OAuth2/JWT; do not package or use a static client certificate.
- [x] 4.5 Verify Android rejects untrusted, expired, not-yet-valid, undersized-RSA, wrong-EKU, and hostname-mismatched server certificates, while preserving standard hostname verification and disallowing TrustAll.
- [x] 4.6 Enable R8 for Release and ensure Release APK/AAB excludes `.p12`/`.pfx`, private keys, test credentials, and cleartext SSL/password logging.
- [ ] 4.7 Add Android unit and emulator/device tests for Debug mTLS, Release asset exclusion, pin backup/rotation, certificate errors, and enrollment behavior.

## 5. Request and Logging Secret Boundaries

- [x] 5.1 Ensure PKCS12 passwords are never included in requests, headers, query parameters, analytics, or backend API contracts; preserve only the documented TLS-protected login password field.
- [x] 5.2 Reject requests that attempt to submit certificate/PKCS12 passwords and verify rejection paths do not log their values.
- [x] 5.3 Scan application and TLS diagnostics to ensure passwords, private keys, full certificate material, and complete bearer tokens are redacted.
- [x] 5.4 Add tests proving PKCS12 password remains local and secret-bearing request/log paths are rejected or redacted.

## 6. CI Security Scanning and Release Gate

- [x] 6.1 Add CI source/configuration scanning for hardcoded passwords, committed local secrets, private keys, TrustAll, hostname-verifier bypasses, cleartext HTTP, and SSL/password logging.
- [x] 6.2 Inspect Release APK/AAB contents and fail if `.p12`/`.pfx`, private keys, test credentials, or certificate passwords are packaged.
- [x] 6.3 Verify CI confirms R8 is enabled for Release and treats unresolved security findings as a release-blocking failure.
- [x] 6.4 Add negative CI fixtures that demonstrate each prohibited pattern fails without printing secret contents.

## 7. End-to-End Verification and Documentation

- [x] 7.1 Add cross-service integration tests for TLS 1.3/RSA mutual authentication, certificate deny-list enforcement, and linked session/JWT revocation.
- [ ] 7.2 Record manual Android emulator/device verification for valid and invalid server identities, client certificate enrollment, login, protected API access, and certificate renewal.
- [x] 7.3 Run affected backend and Android unit/integration suites and confirm Release artifact scans pass.
- [x] 7.4 Document certificate operations, rotation overlap, public-client pin backup/recovery, compromise response, and test-versus-production boundaries.
