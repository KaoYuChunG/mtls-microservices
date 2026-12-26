## 1. Variant Configuration and Manifest Separation

- [x] 1.1 Raise `minSdk` to 29 and define Debug/Release BuildConfig values for base URL, debug test UI, and active/backup SPKI pins, reading Release pins from Gradle properties or environment with empty defaults.
- [x] 1.2 Move `ACCESS_LOCAL_NETWORK` from the main manifest to a Debug manifest; keep `INTERNET` shared and ensure Release runtime code cannot request the Debug-only permission.
- [x] 1.3 Verify Debug retains its current local Gateway URL, local mTLS assets, and negative-test UI while Release uses the placeholder HTTPS URL and disables test controls.

## 2. Variant-Specific TLS Configuration

- [x] 2.1 Refactor the TLS client behind a trust/configuration provider boundary, preserving Debug private-CA and PKCS12 mTLS behavior.
- [x] 2.2 Configure Release with platform default CA trust, TLS 1.3, standard hostname verification, and no Debug client identity or private test CA.
- [x] 2.3 Add conditional Release `CertificatePinner` construction for the configured HTTPS host when an active pin exists, optionally including a backup pin; skip pinning for empty values and reject malformed configured values.

## 3. Tests and Release Artifact Gate

- [ ] 3.1 Add unit tests covering Debug provider selection, Release platform trust selection, active/backup pin behavior, empty-pin behavior, and malformed pin configuration.
- [x] 3.2 Preserve R8 and the existing Release certificate/private-key/test-credential scanner; verify Debug-only assets and permissions are absent from the merged Release output.
- [x] 3.3 Run Android unit tests and assemble Debug and Release; confirm Release R8 and `verifyReleaseCertificateAssets` pass.

## 4. Manual Verification

- [ ] 4.1 Manually verify the existing Debug mTLS login, protected API, and negative-test controls remain functional on a supported API 29+ emulator/device.
- [x] 4.2 Record Release build/artifact verification and document that Release authentication remains unavailable until production client identity enrollment is approved and implemented.
