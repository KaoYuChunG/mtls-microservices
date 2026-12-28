## Why

The Android client currently combines local mTLS test behavior with a single shared networking implementation and has no explicit Release TLS configuration boundary. Separate Debug and Release configurations before selecting production identity enrollment and final Cloudflare pins, while preserving the working local Debug flow.

## What Changes

- **BREAKING:** Raise Android `minSdk` from 24 to 29 to align supported devices with the TLS 1.3 requirement.
- Separate Debug and Release BuildConfig values for base URL, test UI, client certificate strategy, and optional SPKI pins.
- Keep local test assets, local-network permission, and negative-test controls Debug-only; preserve the existing Debug mTLS behavior.
- Add a Release networking skeleton using system CA trust and an optional, host-scoped OkHttp `CertificatePinner`; empty pin configuration remains buildable and does not claim pinning is active.
- Preserve Release R8 and APK/AAB scans that reject test certificates, private keys, and credential markers.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `android-mtls-mvvm`: Specify Debug/Release security separation, minimum Android API level, and Release TLS/pinning skeleton requirements.

## Impact

- Affects `ordermtls/app/build.gradle.kts`, Android manifests, Compose test UI, TLS client/provider implementation, and related unit tests.
- No backend API changes or production client identity enrollment are included. A Release build with placeholder domain and empty pins is a non-production skeleton; the current backend still requires a client certificate, so Release login is not expected to work until a production identity path is approved and implemented.
