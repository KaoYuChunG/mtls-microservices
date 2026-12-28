## ADDED Requirements

### Requirement: Require Gateway mTLS for Order Service access
Order Service SHALL expose protected APIs over HTTPS and MUST require a client certificate issued by the configured service CA whose URI SAN matches one of the runtime-configured Gateway identity allowlist entries. The allowlist MUST support multiple identities during certificate rotation. It MUST present a server certificate valid for the configured internal service hostname. The service MUST NOT provide a plaintext bypass for protected APIs.

#### Scenario: Gateway connects with trusted identity
- **WHEN** the Gateway connects over HTTPS with its valid client certificate and validates the Order Service certificate and hostname
- **THEN** the TLS handshake succeeds and the request reaches Order Service

#### Scenario: Direct or untrusted client connects
- **WHEN** a caller connects without a client certificate or with a certificate not authorized as the Gateway service
- **THEN** the TLS handshake is rejected before protected application routes are executed

#### Scenario: Gateway identity rotates
- **WHEN** the configured identity allowlist contains both the old and new Gateway URI SANs during rotation
- **THEN** Order Service accepts either certificate only if its chain is trusted, and accepts only the new URI SAN after the old entry is removed

#### Scenario: Order Service server certificate is invalid
- **WHEN** the Gateway cannot validate the Order Service certificate chain or hostname
- **THEN** the Gateway rejects the connection and the protected request is not processed

### Requirement: Trust identity headers only from the authenticated Gateway
Order Service SHALL accept `X-User-Id` and `X-User-Roles` only on a connection authenticated as the Gateway service and MUST reject missing or malformed identity context on protected operations. It MUST NOT expose protected operations through a path that bypasses the Gateway mTLS boundary.

#### Scenario: Authenticated Gateway supplies verified identity
- **WHEN** a request arrives over the authenticated Gateway mTLS connection with non-empty `X-User-Id` and valid `X-User-Roles`
- **THEN** Order Service evaluates the operation's role policy using those values

#### Scenario: Identity context is absent or malformed
- **WHEN** an authenticated Gateway request reaches a protected operation without a valid user identity context
- **THEN** Order Service returns HTTP 401 and does not perform the operation

#### Scenario: User role is insufficient
- **WHEN** the authenticated identity lacks the role required by the order operation
- **THEN** Order Service returns HTTP 403 without performing the operation
