## ADDED Requirements

### Requirement: Enforce TLS 1.3 and RSA mutual TLS identities
Gateway and protected backend mTLS endpoints SHALL negotiate TLS 1.3 without plaintext or protocol-downgrade fallback. Each mTLS peer certificate MUST use RSA with a key size of at least 2048 bits; 3072-bit RSA is recommended. ECDSA P-256 MAY be supported in addition to RSA but MUST NOT replace required RSA compatibility. A server accepting mTLS clients MUST validate the configured trust chain, certificate validity, SAN, EKU, expected peer identity, and configured revocation state before processing the request.

#### Scenario: Valid RSA peer certificates complete mutual TLS
- **WHEN** Gateway and a backend present currently valid RSA certificates of at least 2048 bits with matching SAN and EKU, trusted chains, and no deny-list entries
- **THEN** they negotiate TLS 1.3, authenticate both peers, and process the request over the encrypted channel

#### Scenario: Invalid peer certificate or weaker protocol is rejected
- **WHEN** either peer presents an untrusted, expired, not-yet-valid, wrong-SAN, wrong-EKU, undersized RSA, revoked certificate, or attempts a protocol below TLS 1.3
- **THEN** the TLS handshake or peer authorization fails before application data is accepted

### Requirement: Android strictly validates backend server identity
Android clients MUST validate the backend certificate chain, certificate validity period, and requested hostname using standard TLS verification. They MUST NOT use TrustAll trust managers, accept expired certificates, or bypass hostname verification. Public consumer releases MUST use standard TLS with SPKI pinning that includes a separately provisioned backup pin and OAuth2/JWT authentication instead of a statically bundled client certificate.

#### Scenario: Android accepts a valid backend identity
- **WHEN** Android connects to a configured hostname and the server presents a currently valid certificate chaining to the configured trust anchors with a matching SAN and, for public consumer builds, a matching active or backup SPKI pin
- **THEN** the TLS connection proceeds and the app may submit the authenticated API request

#### Scenario: Android rejects an invalid backend identity
- **WHEN** the server certificate is untrusted, expired, not-yet-valid, hostname-mismatched, or fails the configured SPKI pins
- **THEN** Android terminates the connection and reports a TLS/certificate error without sending credentials or bearer tokens

### Requirement: Separate environment configuration and govern public-client SPKI pin operations
Android SPKI pin configuration MUST be isolated to Release/production build configuration (for example, Release-only build config or environment-specific provider) and MUST NOT be hardcoded in shared networking code in a way that blocks or affects Debug local testing (such as `10.0.2.2`, `localhost`, or the 30-day local test CA). Before shipping a public consumer Release with SPKI pinning enabled, the team MUST finalize and document three operational procedures:

1. **Active and backup SPKI pin generation and storage:** Generate SHA-256 SubjectPublicKeyInfo (SPKI) pins from the active server public key and a separately provisioned backup server key pair; assign clear ownership and store private backup keys and pin metadata in approved custody outside committed source or APK secrets.
2. **Planned rotation sequence:** Ship an App release containing both the active and backup pins before rotating the server key; switch the server to the backup key/certificate while both pins remain accepted; remove the old pin only after supported old client versions have retired.
3. **Emergency recovery channel:** Provide an independently authenticated recovery channel (for example, a forced app update prompt) so clients cannot be permanently locked out if a pinned key is compromised, lost, or misconfigured.

#### Scenario: Debug local testing is unaffected by production SPKI pins
- **WHEN** a developer builds and runs a Debug variant against a local test Gateway (such as `https://10.0.2.2:8445` with the local test CA)
- **THEN** production SPKI pins are not applied to the Debug variant and local mTLS testing continues to work without changing shared pinning logic

#### Scenario: Planned SPKI pin rotation avoids client lockout
- **WHEN** the server key is scheduled for rotation in a public consumer Release
- **THEN** clients already carry both the active and backup pins before the server switches keys, and the old pin is removed only after supported legacy client versions have retired

#### Scenario: Pre-launch pin governance blocks unapproved public release
- **WHEN** a public consumer Release attempts to enable SPKI pinning without documented active/backup pin generation and custody, rotation sequence, and an emergency recovery channel
- **THEN** release readiness review blocks publication until all three operational procedures are approved and verified

### Requirement: Keep PKCS12 passwords and sensitive material off the wire and out of logs
An Android PKCS12 password MUST be used only in local process memory to unlock the client private key and MUST NOT be sent in HTTP headers, body, query parameters, telemetry, or any backend API. Backends MUST reject requests that attempt to submit a PKCS12/certificate password as a credential field or header and MUST NOT log it. The legitimate account password in the defined login request is distinct and MUST only be sent over TLS. Private-key bytes, PKCS12 passwords, full certificate material, and complete bearer tokens MUST NOT appear in application or TLS diagnostic logs.

#### Scenario: Login uses TLS without transmitting the PKCS12 password
- **WHEN** a client unlocks its test or provisioned private key locally and submits valid login credentials over a mutually authenticated TLS connection
- **THEN** only the documented login fields are sent to the backend, and no PKCS12 password or private-key material is transmitted or logged

#### Scenario: Request attempts to transmit a PKCS12 password
- **WHEN** a request includes a PKCS12/certificate password in a header, query parameter, or non-login API field
- **THEN** the API boundary rejects the request, does not use that value for authentication, and emits no log containing the value

### Requirement: Isolate Android Debug/test credentials from Release artifacts
Android Debug/test builds MAY use local test `.p12` assets and MUST obtain the password through runtime user input, never a source default, committed file, or build-time injected APK value. The password MUST remain in process memory only long enough to unlock the private key and MUST be cleared from the input state and mutable character buffer after use. Release builds MUST fail if a `.p12`, `.pfx`, private key, or test credential is packaged in the APK/AAB, MUST enable R8 shrinking/obfuscation, and MUST remove cleartext SSL/password logging. Relevant local secret paths MUST be ignored by version control.

#### Scenario: Debug test build uses locally injected test material
- **WHEN** a developer runs a Debug/test build with test material and enters its password at runtime
- **THEN** the client can load the test identity while the password remains outside tracked source and is used only in memory

#### Scenario: Release build rejects bundled private credentials
- **WHEN** a Release APK/AAB would include a `.p12`/`.pfx`, private key, hardcoded password, or test credential, or Release shrinking is disabled
- **THEN** the build or mandatory CI artifact check fails and the artifact is not published

### Requirement: Provision production Android identities with platform-protected keys
Managed-device deployments SHOULD use Android KeyChain to obtain enterprise-issued client identities. An app-managed client identity MUST generate an RSA key pair directly in AndroidKeyStore with a non-exportable private key, submit only a CSR/public key for issuance, and receive a short-lived certificate. Production Android builds MUST NOT rely on a shared static test `.p12` identity.

#### Scenario: Device obtains an individually issued identity
- **WHEN** a managed or app-managed device completes an approved enrollment flow
- **THEN** the device uses a per-device KeyChain identity or a non-exportable AndroidKeyStore RSA private key and receives a short-lived certificate bound to that public key

#### Scenario: Production app attempts to use a shared static identity
- **WHEN** a production release is configured with a shared APK-bundled client private key or `.p12`
- **THEN** release validation blocks publication and requires the approved device enrollment mechanism

### Requirement: Rotate short-lived certificates with a safe overlap
Production client certificates MUST have a maximum 30-day lifetime. Routine renewal MUST begin during days 20–24 using a new RSA key alias and certificate while the previous identity remains valid for a bounded overlap. The client MUST confirm successful use of the new identity before removing the old alias. Rotation MUST NOT disable chain, identity, or revocation checks.

#### Scenario: Day 20–24 rotation succeeds without downtime
- **WHEN** a certificate enters its configured day 20–24 renewal window and the new key/certificate is issued and accepted by the backend
- **THEN** the client switches to the new identity, continues secure requests during the bounded overlap, and removes the old alias after successful use

#### Scenario: New certificate is not accepted during rotation
- **WHEN** the new certificate fails chain, identity, validity, or revocation checks
- **THEN** the client does not switch or delete the still-valid old identity and reports renewal failure without weakening TLS validation

### Requirement: Deny compromised certificates and revoke linked sessions
Gateway and backend services MUST support deny-list checks by SHA-256 certificate fingerprint and serial number. A certificate matching either deny-list key MUST be rejected before protected application processing. A confirmed compromise MUST trigger revocation of sessions and JWTs associated with that certificate identity without waiting for certificate expiration; if authoritative revocation state is unavailable, protected requests MUST fail closed.

#### Scenario: Non-revoked identity is accepted
- **WHEN** a trusted, valid certificate is absent from the current fingerprint and serial-number deny lists
- **THEN** normal peer identity checks continue and the request may be processed

#### Scenario: Deny-listed identity and its sessions are blocked
- **WHEN** a peer certificate matches a deny-listed SHA-256 fingerprint or serial number after a compromise event
- **THEN** the TLS/application boundary rejects the request and linked sessions and JWTs are revoked or denied, even if the certificate has not expired

### Requirement: Continuously scan source, configuration, and release artifacts
CI MUST run automated checks for `.p12`/`.pfx` and private-key material in Release APK/AAB assets, committed or hardcoded passwords, secrets in BuildConfig/source, TrustAll or hostname-verifier bypasses, cleartext HTTP/SSL logging, and disabled Release R8. CI MUST distinguish permitted ignored Debug-only test assets from distributable artifacts and MUST fail the release gate on an unresolved finding.

#### Scenario: Secure release passes all artifact scans
- **WHEN** CI scans the source/configuration and assembled Release artifact and finds no prohibited credential, insecure TLS override, cleartext secret path, or missing R8 setting
- **THEN** the security checks pass and the Release artifact may proceed to signing/publication gates

#### Scenario: CI detects a release security violation
- **WHEN** CI finds a bundled client `.p12`, private key, hardcoded password, TrustAll/hostname bypass, prohibited cleartext logging, or disabled R8
- **THEN** the release pipeline fails with a finding that identifies the artifact or configuration location without printing secret contents
