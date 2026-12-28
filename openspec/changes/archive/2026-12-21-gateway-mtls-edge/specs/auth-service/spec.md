## ADDED Requirements

### Requirement: Require Gateway mTLS for internal Auth Service access
Auth Service SHALL expose its login and JWKS endpoints over HTTPS for Gateway access and MUST require a client certificate issued by the configured service CA. It MUST present a server certificate valid for the configured internal service hostname. The Auth Service MUST NOT expose these endpoints over a plaintext HTTP fallback in the production topology. Its JWT signing private key MUST remain exclusively in Auth Service.
Auth Service MUST authorize the Gateway client using one or more runtime-configured URI SAN identities, allowing multiple identities during certificate rotation; it MUST NOT depend on a hard-coded subject DN.

#### Scenario: Gateway presents a trusted service certificate
- **WHEN** the Gateway connects over HTTPS with a valid client certificate and validates the Auth Service server certificate and hostname
- **THEN** the TLS handshake succeeds and the existing login or JWKS endpoint contract is served

#### Scenario: Client without Gateway identity connects
- **WHEN** a caller omits its client certificate or presents a certificate not trusted as the Gateway service identity
- **THEN** the TLS handshake is rejected before login credentials or JWKS requests are processed

#### Scenario: Gateway identity rotates
- **WHEN** the configured identity allowlist contains both the old and new Gateway URI SANs during rotation
- **THEN** Auth Service accepts either certificate only if its chain is trusted, and accepts only the new URI SAN after the old entry is removed

#### Scenario: Preserve JWT signing-key boundary
- **WHEN** Auth Service signs a JWT and serves JWKS over the mTLS connection
- **THEN** the JWT is signed with the Auth Service private key and only public key parameters are exposed through JWKS

#### Scenario: Internal server certificate validation fails
- **WHEN** the Gateway cannot validate Auth Service's certificate chain or configured hostname
- **THEN** the Gateway rejects the connection and Auth Service receives no login credentials
