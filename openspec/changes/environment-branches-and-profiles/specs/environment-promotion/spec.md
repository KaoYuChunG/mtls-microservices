## ADDED Requirements

### Requirement: Repository environment branch promotion
The repository SHALL maintain `dev`, `uat`, and `main` branches for development,
UAT, and production promotion. `main` SHALL remain the production baseline.
Changes SHALL promote in `dev -> uat -> main` order through pull requests.
Direct writes to `uat` and `main` SHALL be restricted by branch protection.

#### Scenario: Developer promotes a reviewed change
- **WHEN** a change is merged into `dev` and passes required checks
- **THEN** it SHALL be promotable to `uat` through a pull request

#### Scenario: UAT promotion reaches production
- **WHEN** the change passes UAT checks and is reviewed
- **THEN** it SHALL be promotable to `main` through a separate pull request

### Requirement: Environment profiles
Every backend service SHALL retain environment-independent values in
`application.yaml` and SHALL support `application-dev.yaml`,
`application-uat.yaml`, and `application-prod.yaml`. Spring profiles SHALL be
selected by `SPRING_PROFILES_ACTIVE` or an equivalent deployment setting.
Secret values SHALL be supplied externally and SHALL NOT be stored in profile
files.

#### Scenario: Development starts locally
- **WHEN** `dev` profile and local generated TLS material are selected
- **THEN** the service SHALL start with the existing flexible local configuration

#### Scenario: UAT starts with external deployment secrets
- **WHEN** `uat` profile is selected and UAT URLs, stores, database credentials,
  and JWT material are provided externally
- **THEN** the service SHALL start without development secrets or local SANs

#### Scenario: Production starts with production secrets
- **WHEN** `prod` profile is selected
- **THEN** the service SHALL use only externally supplied approved production
  identities and SHALL reject test CA or development SAN configuration

### Requirement: Secret and certificate isolation
Private keys, PKCS12 files, JWT signing keys, certificate passwords, database
passwords, and login passwords SHALL NOT be committed to Git or embedded in
source-controlled profile files.

#### Scenario: Repository scan finds prohibited material
- **WHEN** CI scans a change or generated deployment artifact
- **THEN** private key material, test `.p12`/`.pfx` files, test passwords, or
  test CA certificates SHALL cause the security gate to fail
