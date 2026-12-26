## Why

The Android client must demonstrate the complete microservice security flow: mutual TLS validates the client-server channel, RSA-signed JWTs validate user identity and roles, and MVVM separates security/network behavior from Compose UI state. The existing `ordermtls` module is only a default Compose scaffold, so it needs a focused implementation change before backend integration.

## What Changes

- Add an MVVM Android architecture to `ordermtls/` using ViewModels, repositories, UI state models, and Compose.
- Add mTLS HTTP connections with a private-CA trust store and a device-specific or test client certificate from a PKCS12 `.p12`.
- Verify the private-CA server certificate and hostname without TrustAll or hostname-verifier bypasses.
- Add login and protected API flows. Login requests SHALL use the mutually authenticated connection and bearer the RSA-signed JWT on protected calls.
- Verify received JWT responses as needed using the public RSA/JWKS trust material rather than embedding or exposing JWT private keys.
- Keep client certificates, private keys, certificate passwords, and local test credentials out of source control.
- Add unit tests for ViewModel and repository security logic and manual emulator/device verification.

## Capabilities

### New Capabilities
- `android-mtls-mvvm`: Android MVVM client implementation for mutual TLS, RSA/JWT login, and protected API access.

### Modified Capabilities
- None

## Impact

- `ordermtls/app/`: Kotlin, Compose, Android manifest, resources, test setup, and Gradle dependencies.
- New client trust material and test-only PKCS12 assets; secret assets and passwords SHALL remain excluded from source control.
- Integration contracts with `auth-service`, `api-gateway`, and `orderservice` remain read-only: HTTP login, bearer access token, JWKS, and internal user headers are defined in those services.
