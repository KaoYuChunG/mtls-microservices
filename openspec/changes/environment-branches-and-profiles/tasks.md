## 1. Git Promotion Branches

- [x] 1.1 Create local `dev` and `uat` branches from `main`.
- [x] 1.2 Push `dev` and `uat` to the GitHub `origin` remote.
- [x] 1.3 Configure branch protection or document required checks for `uat` and `main`.
- [x] 1.4 Document `dev -> uat -> main` promotion and production merge policy.

## 2. Shared and Environment Spring Profiles

- [x] 2.1 Add `application-dev.yaml`, `application-uat.yaml`, and
  `application-prod.yaml` to Auth Service.
- [x] 2.2 Add `application-dev.yaml`, `application-uat.yaml`, and
  `application-prod.yaml` to API Gateway.
- [x] 2.3 Add `application-dev.yaml`, `application-uat.yaml`, and
  `application-prod.yaml` to Order Service.
- [x] 2.4 Replace development-only or secret-bearing defaults with required
  environment variables and profile-safe placeholders.
- [x] 2.5 Add startup/configuration tests that reject missing UAT/prod secrets
  and development-only identities outside `dev`.

## 3. UAT Deployment Configuration

- [x] 3.1 Create deployment templates or environment-variable manifests for UAT
  hosts, database, SAN allowlists, JWKS/JWT issuer, and TLS paths.
- [x] 3.2 Document UAT certificate issuance, secret storage, and rotation inputs
  without adding private material to Git.
- [x] 3.3 Extend Docker/Compose setup for UAT-like local simulation only if
  needed; do not alter the existing dev Compose behavior.
- [x] 3.4 Record cloud-provider prerequisites and explicit blockers; do not
  claim UAT is deployed until infrastructure and DNS exist.

## 4. CI and Secret Gates

- [x] 4.1 Update GitHub Actions to test shared, dev, UAT, and prod profile
  parsing without real secrets.
- [x] 4.2 Preserve backend unit, local mTLS integration, Android Debug/Release,
  R8, and repository secret/certificate scanner gates.
- [x] 4.3 Verify a UAT promotion pull request cannot merge when required checks
  fail or prohibited secrets are detected.

## 5. Android Environment Readiness

- [x] 5.1 Keep Android Debug as the local flexible mTLS environment.
- [x] 5.2 Keep Android Release as system-CA trust with optional pins and no test
  client identity.
- [x] 5.3 Add an Android UAT build-only variant with placeholder URL; require
  an active syntactically valid pin and block distribution until endpoint/pins
  are approved.
- [x] 5.4 Verify UAT/Release assets contain no local `.p12`, private CA, private
  key, or test credential material.

## 6. Manual Verification and Rollback

- [ ] 6.1 Verify local dev profile starts with the existing Docker Compose and
  generated certificates.
- [ ] 6.2 Verify UAT-like profile configuration starts with mocked or externally
  supplied non-secret test inputs and rejects missing secrets.
- [x] 6.3 Verify production profile never loads dev/UAT test SANs or certificates.
- [x] 6.4 Record a rollback procedure for reverting a bad UAT or production
  promotion without restoring development trust settings.
