# UAT deployment blockers

UAT configuration is ready for deployment, but UAT is not currently deployed.
Before provisioning UAT, collect:

1. Hosting platform and account.
2. UAT DNS names for Gateway, Auth Service, and optional public endpoints.
3. UAT certificate issuance process and approved CA/public trust model.
4. UAT server/client `.p12` identities and SAN URI allowlists.
5. Dedicated UAT PostgreSQL database and least-privilege credentials.
6. JWT signing private key, key ID, issuer, and JWKS publication.
7. Secret-manager or deployment-platform secret delivery mechanism.
8. Certificate/key rotation owner and rollback procedure.

No private or usable secret values are stored in this repository. Use
`.env.uat.example` as a variable-name template and inject real values only at
deployment time.
