## Context

The repository currently runs a single local Docker Compose topology and three
Spring services that use shared `application.yaml` values with environment
variable overrides. All three services require TLS stores, passwords, database
credentials, SAN allowlists, and a JWT key. The test CA and private keys are
generated locally and ignored by Git. `main` is the only branch and the
repository has no UAT deployment workflow.

## Goals / Non-Goals

**Goals:**
- Establish `dev`, `uat`, and `main` branches with a clear promotion direction.
- Split each backend service into shared and environment-specific Spring
  configuration.
- Keep development generated credentials local and replaceable.
- Define UAT configuration as deployable while separating infrastructure from
  application configuration.
- Prevent production and UAT identities, databases, users, and secrets from
  inheriting development defaults.
- Preserve existing unit, integration, security, R8, and Android Release gates.

**Non-Goals:**
- Provision a cloud host, DNS zone, public certificate, or UAT database.
- Store private keys or secret values in Git.
- Replace the existing Docker Compose development topology.
- Introduce a production client certificate into the Android app.
- Rename or redesign existing API routes, JWT claims, or role semantics.

## Decisions

- **Branch model:** `main` is the production baseline. `dev` is the integration
  branch for active local-compatible changes. `uat` receives reviewed changes
  promoted from `dev`. `main` receives only reviewed UAT promotions. Direct
  pushes to `uat` and `main` are treated as policy violations.
- **Profile model:** Each Spring service keeps environment-independent values
  in `application.yaml`. Add `application-dev.yaml`, `application-uat.yaml`,
  and `application-prod.yaml` to the service resources. Spring activates a
  profile with `SPRING_PROFILES_ACTIVE` or an approved deployment command.
- **Configuration precedence:** Profile files may set non-secret defaults;
  environment variables and a deployment secret manager override profile
  values. Database passwords, JWT private-key paths, PKCS12 passwords, and CA
  trust material are always injected externally.
- **Development:** Reuse generated local CA and PKCS12 identities from ignored
  `.secrets` directories, Docker Compose host publication, and the existing
  local SAN allowlists. Missing local secrets may fail fast with an actionable
  configuration error.
- **UAT:** Use a distinct CA or trusted public certificate chain, distinct
  server/client identities, distinct database credentials and database, and
  UAT-specific hostnames/SANs. UAT environment variables and secrets will be
  represented in deployment templates or CI variables, not embedded in YAML.
- **Production:** Require approved production domains, certificate issuance,
  private-identity enrollment, secret storage, and database provisioning.
  Production files contain no test passwords or development SAN values.
- **Android:** Keep Debug local behavior. Provide a UAT build variant now with a
  placeholder URL and mandatory UAT pins; it can be compiled with non-production
  test pins but is not distributable until the UAT endpoint and real pins are
  approved. Release similarly requires production pins. Both variants use
  system CA trust and no test CA/client asset.
- **CI/CD:** Existing push/PR security tests remain mandatory. UAT promotion
  must run the backend unit suites, security scanner, Docker/Compose
  integration test, and Android build applicable to the branch. Cloud deployment
  remains blocked until UAT infrastructure and secrets are provided.

## Risks / Trade-offs

- **[Risk] Branch names may diverge from GitHub defaults** -> Keep `main`,
  create `dev` and `uat` locally and remotely, and document the promotion PR
  order before implementation.
- **[Risk] UAT secrets could accidentally be committed** -> Keep secret values
  in ignored `.env` files or a secret manager; CI should use masked variables
  and a repository secret scan.
- **[Risk] Profile values may be overridden accidentally** -> Centralize profile
  selection and required-variable validation in service startup.
- **[Risk] UAT and production could reuse the local test CA** -> Add startup
  or deployment checks that reject test identity filenames and local SAN
  values outside `dev`.
- **[Risk] Certificate and secret rotation may cause downtime** -> Define
  staged trust-store rotation and keep old/backup identities only until peers
  have moved.

## Migration Plan

1. Create and push `dev` and `uat`; retain `main` as the existing production
   branch baseline.
2. Add shared/profile YAML and `.env` documentation for all three backend
   services.
3. Add startup checks or tests for profile/required-secret behavior.
4. Update CI to activate and test each applicable profile.
5. Add UAT deployment templates only after the hosting platform and DNS inputs
   are known.
6. Merge profile changes through `dev -> uat -> main` after each gate passes.

**Rollback:** Promote the prior known-good commit from `main` and disable the
UAT deployment profile. Do not fall back to local test private keys or trust-all
TLS settings.

## Open Questions

- Which hosting platform will run UAT: VPS, AWS, GCP, Azure, or another provider?
- What UAT domain, public certificate, private-CA model, and database provider
  will be used?
- Where will UAT/production secrets live, and who owns certificate rotation?
- Will Android receive a dedicated UAT BuildConfig variant now or after UAT
  infrastructure is available?
