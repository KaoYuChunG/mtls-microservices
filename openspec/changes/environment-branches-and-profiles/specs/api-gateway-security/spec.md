## ADDED Requirements

### Requirement: Gateway environment profile isolation
API Gateway SHALL separate shared configuration, development, UAT, and
production settings. Environment-specific settings SHALL include inbound/outbound
TLS stores and passwords, downstream base URLs, JWKS URI, JWT issuer, and client
SAN allowlists.

#### Scenario: Gateway routes UAT traffic
- **WHEN** the UAT profile is active
- **THEN** Gateway SHALL use UAT downstream URLs and UAT TLS identities without
  using local Docker service names or development SAN values

#### Scenario: Gateway rejects missing UAT secrets
- **WHEN** the UAT profile is active and a required UAT secret or store is absent
- **THEN** Gateway SHALL fail startup or return an explicit configuration error
  instead of falling back to development credentials
