## Why

The repository has a working local mTLS stack and `main` branch, but it has no
explicit `dev`/`uat` promotion model or variant-specific Spring configuration.
This makes it unclear which URLs, TLS identities, database settings, and
secrets belong to local development, UAT, or production.

## What Changes

- Create Git promotion branches: `dev`, `uat`, and keep `main` as production.
- Define `main <- uat <- dev` promotion expectations, with pull requests for
  promotion and branch protection aligned with test and security gates.
- Add shared `application.yaml` plus environment-specific Spring profiles:
  `application-dev.yaml`, `application-uat.yaml`, and `application-prod.yaml`
  for Auth Service, API Gateway, and Order Service.
- Keep local development flexible: generated test CA, PKCS12 identities,
  environment overrides, and JWT signing material remain outside Git.
- Define UAT as a deployable but not necessarily deployed environment. UAT
  configuration and deployment prerequisites will be recorded without
  provisioning a cloud host until credentials and hosting details exist.
- Define production as system-CA or approved private-CA trust with unique
  certificates and secrets; never reuse development credentials.
- Add a build-only Android UAT variant with a placeholder endpoint and required
  pin configuration; do not distribute it until the UAT endpoint and pins are
  approved.
- Preserve Release artifact checks and prohibit private keys, `.p12` files,
  test CA certificates, passwords, and test credentials in Git or release artifacts.

## Capabilities

### New Capabilities

- `environment-promotion`: Branch, profile, secret, certificate, and
  promotion contract for dev/UAT/production environments.

### Modified Capabilities

- `auth-service`: Add environment-profile selection and environment-specific
  TLS/database/JWT configuration requirements.
- `api-gateway-security`: Add environment-profile selection and
  environment-specific inbound/outbound TLS and downstream URL requirements.
- `order-service-security`: Add environment-profile selection and
  environment-specific TLS/database trust requirements.
- `android-mtls-mvvm`: Extend build/environment configuration for UAT only
  after the UAT endpoint and production pin policy are established.

## Impact

- Affects `authservice`, `gateway`, `orderservice`, Android build variant
  configuration, Docker/Compose setup, `.github/workflows`, documentation,
  and environment-specific secret provisioning.
- No backend API response contracts or database schemas are expected to change.
- UAT cloud infrastructure is not created in this change; cloud provider,
  DNS, certificate issuance, and secret-manager details remain deployment
  prerequisites.
