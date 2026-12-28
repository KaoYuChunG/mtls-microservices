## ADDED Requirements

### Requirement: Auth Service environment profile isolation
Auth Service SHALL separate shared configuration, development, UAT, and
production settings. UAT and production SHALL use distinct database credentials,
JWT signing keys, TLS stores, and client SAN allowlists; development SHALL retain
the generated local test CA behavior.

#### Scenario: Auth Service selects the UAT profile
- **WHEN** `SPRING_PROFILES_ACTIVE=uat` is set and UAT secrets are available
- **THEN** Auth Service SHALL use UAT database, JWT, and mTLS settings only

#### Scenario: Auth Service is started in production
- **WHEN** `SPRING_PROFILES_ACTIVE=prod` is set
- **THEN** Auth Service SHALL require production JWT and mTLS secret inputs and
  SHALL NOT fall back to development defaults or test identities
