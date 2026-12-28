## ADDED Requirements

### Requirement: Android UAT build configuration
Android SHALL provide an explicit UAT build variant with a placeholder HTTPS
endpoint and mandatory UAT SPKI pin validation. The variant SHALL use system CA
trust and SHALL NOT include private-CA test assets or test client identity.
UAT APKs SHALL NOT be distributed until the real endpoint and independently
verified UAT pins replace build-only placeholder values.

#### Scenario: UAT endpoint is not yet approved
- **WHEN** no UAT DNS endpoint or certificate policy exists
- **THEN** UAT builds SHALL use a placeholder endpoint and SHALL not be treated
  as deployable or distributable artifacts

#### Scenario: UAT variant is added
- **WHEN** the UAT variant is assembled with a syntactically valid pin
- **THEN** it SHALL use variant-specific BuildConfig values, TLS 1.3, and system
  CA trust while keeping local `.p12` assets and negative-test UI out of the APK

#### Scenario: UAT pin is missing or malformed
- **WHEN** the UAT active pin is empty or active/backup pin encoding is invalid
- **THEN** UAT assembly SHALL fail before producing a distributable artifact
