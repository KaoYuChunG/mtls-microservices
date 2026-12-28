# Environment profiles

## Profiles

Each backend service loads `application.yaml` first, then applies the active
Spring profile:

- `dev`: local Docker/IntelliJ development with generated test CA and PKCS12
  identities.
- `uat`: deployable UAT configuration with UAT-only DNS, SANs, database,
  certificates, and secrets.
- `prod`: production configuration with approved domains, certificates,
  database, and signing keys.

Activate a profile with:

```bash
export SPRING_PROFILES_ACTIVE=dev
```

Use `uat` or `prod` only from their deployment runtime. Do not set a profile
to `dev` with UAT or production credentials.

## Secret boundaries

Private keys, `.p12`/`.pfx` files, store passwords, database passwords, and JWT
signing keys must come from environment variables or a deployment secret
manager. The `.env.uat.example` and `.env.prod.example` files document variable
names only; they contain no usable secret values.

The development workflow may continue using ignored `authservice/.secrets`,
`gateway/.secrets`, and `orderservice/.secrets` directories.

## Required deployment inputs

UAT/prod deployments must provide:

- unique server and service-client identities with environment-specific SAN URI
  identities;
- trust stores that contain only the approved UAT or production CA chain;
- a dedicated database and least-privilege app credentials;
- an Auth Service JWT private key and matching public JWKS configuration;
- approved public DNS hostnames for Gateway and Auth Service;
- certificate and secret rotation ownership.

The UAT profile is not considered deployed until hosting, DNS, certificates,
database, and secret-manager inputs exist. A profile file alone is not a UAT
deployment.
