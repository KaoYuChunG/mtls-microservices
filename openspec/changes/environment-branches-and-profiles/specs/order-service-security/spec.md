## ADDED Requirements

### Requirement: Order Service environment profile isolation
Order Service SHALL separate shared configuration, development, UAT, and
production settings. UAT and production SHALL use distinct database credentials,
server/client trust stores, and Gateway SAN allowlists.

#### Scenario: Order Service starts locally in dev
- **WHEN** the dev profile and generated local test identities are selected
- **THEN** Order Service SHALL preserve the existing Docker Compose mTLS flow

#### Scenario: Order Service starts in UAT
- **WHEN** the UAT profile and UAT secrets are selected
- **THEN** Order Service SHALL trust only the approved UAT Gateway identity and
  SHALL NOT trust or load the local development CA
