## MODIFIED Requirements

### Requirement: Establish mutually authenticated backend connections
The Android app SHALL select TLS configuration by build variant. Debug SHALL use the local test private-CA trust manager and the Android test client certificate/private key from PKCS12. UAT and Release SHALL use the platform default CA trust manager, SHALL NOT trust the local test CA, and SHALL NOT package or load the Debug test client identity. All variants MUST preserve TLS 1.3 and standard hostname verification. UAT and Release builds SHALL require a syntactically valid active SHA-256 SPKI pin and SHALL fail assembly when it is missing or malformed. A non-empty backup pin MAY be added as an additional accepted pin and SHALL also be validated when configured. Debug MAY omit pins and SHALL NOT fail solely because pin configuration is empty. No variant may claim pinning is enabled when no valid pinner is configured.

#### Scenario: Debug preserves local mTLS behavior
- **WHEN** a Debug build connects to the configured local backend using the local private CA and valid test client PKCS12
- **THEN** the existing TLS 1.3 mTLS flow succeeds with standard hostname verification and the local negative-test controls remain available

#### Scenario: Release uses platform trust and does not load test identity
- **WHEN** a Release build creates its backend client
- **THEN** it uses platform CA trust, preserves hostname verification, does not load the Debug private CA or PKCS12 identity, and does not enable Debug negative-test controls

#### Scenario: Release rejects an untrusted server
- **WHEN** a Release backend server certificate is not trusted by the platform CA trust configuration
- **THEN** the client rejects the connection and reports a TLS/certificate failure

#### Scenario: UAT and Release pins are applied
- **WHEN** UAT or Release has an HTTPS base URL and a valid active SPKI pin, with an optional valid backup pin
- **THEN** the client applies the configured pin set only to that URL host; when the active pin is empty, the build fails and no artifact is considered releasable

#### Scenario: Debug permits empty pin configuration
- **WHEN** a Debug build or unit test has no active SPKI pin
- **THEN** the client does not require pinning and does not fail solely because the pin is empty

#### Scenario: UAT or production pin configuration is mandatory
- **WHEN** a UAT or production Android build has no active SPKI pin or has malformed active/backup pin values
- **THEN** the build SHALL fail during Gradle configuration/validation before a release artifact is produced

#### Scenario: Release has no production client identity in Phase 1
- **WHEN** the Phase 1 Release client connects to a backend that requires a client certificate
- **THEN** the handshake is expected to fail until a production identity path is separately approved and implemented

## ADDED Requirements

### Requirement: Isolate Android Debug and Release configuration
The Android app SHALL set `minSdk` to at least 29. Debug and Release SHALL have distinct BuildConfig or equivalent variant configuration for the backend base URL and test UI. Debug SHALL retain the current local URL, local mTLS test assets, and negative-test controls. Release SHALL use an HTTPS placeholder base URL until the production domain is approved, SHALL set the debug-test UI flag to false, and SHALL provide optional active and backup SPKI pin values through Gradle properties or environment configuration with empty defaults. The `INTERNET` permission SHALL remain available to both variants. `ACCESS_LOCAL_NETWORK` and any other local-only permission SHALL be declared only in the Debug manifest, and Release code SHALL NOT request it.

#### Scenario: Debug configuration remains usable
- **WHEN** the Debug variant is assembled and run
- **THEN** it uses the existing local backend URL and local test mTLS flow, and exposes the negative-test UI

#### Scenario: Release has no Debug-only permission or test controls
- **WHEN** the Release manifest and application are assembled
- **THEN** the merged manifest does not declare `ACCESS_LOCAL_NETWORK`, and the Release UI does not expose Debug mTLS negative-test controls

#### Scenario: Unsupported Android versions are excluded
- **WHEN** the app is installed on a device below API 29
- **THEN** Android refuses installation because the package minimum SDK is 29

### Requirement: Preserve Release artifact security gates
The Release build SHALL keep R8 enabled and SHALL run the existing APK/AAB asset verification so that local `.p12`/`.pfx` files, private keys, local CA certificates, and test credentials cause the Release gate to fail. Debug-only assets SHALL NOT be packaged into Release artifacts.

#### Scenario: Release artifact contains no local test identity
- **WHEN** a Release APK/AAB is assembled
- **THEN** the artifact scan passes only if it contains no prohibited test certificates, private keys, CA certificates, or test credentials, and R8 is enabled

#### Scenario: Release artifact contains prohibited material
- **WHEN** a Release APK/AAB includes a prohibited local certificate, private key, CA certificate, or test credential
- **THEN** the artifact verification task fails and the artifact is not considered releasable
