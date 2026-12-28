## Context

`ordermtls` currently has one shared OkHttp TLS implementation and a single `minSdk` of 24. The local private CA, test PKCS12 identity, and negative-test UI are already under Debug-specific assets/UI paths, but `ACCESS_LOCAL_NETWORK` is declared in the main manifest. Release enables R8 and has an APK scanner that rejects certificate and private-key assets. The backend currently requires a client certificate, while the production Android identity path and public endpoint/pins have not been selected.

## Goals / Non-Goals

**Goals:**
- Separate local Debug test configuration and Release networking configuration without regressing the working Debug mTLS flow.
- Require Android API 29 or newer for TLS 1.3 support.
- Ensure the Release app uses platform CA trust and optionally supports host-scoped SPKI pins.
- Keep test assets and local-network permission out of Release, and retain R8 and artifact scanning.

**Non-Goals:**
- Select or implement production client-certificate enrollment, AndroidKeyStore/KeyChain, or CSR issuance.
- Choose the final production domain or Cloudflare pins.
- Claim the Release skeleton can authenticate against the current client-auth-required backend before production client identity is implemented.

## Decisions

- **Build variant contract:** Use variant-specific BuildConfig fields for base URL, debug test UI, and active/backup pins. Debug defaults to the existing local Gateway URL and enables local negative-test controls. Release defaults to the placeholder HTTPS domain, disables debug test UI, and reads optional public pin values from Gradle properties or environment variables. No private credentials are placed in BuildConfig.
- **Minimum API:** Raise `minSdk` to 29. This is an intentional support-boundary change; devices below API 29 will no longer install the app.
- **Manifest permission:** Keep `INTERNET` in the main manifest. Move `ACCESS_LOCAL_NETWORK` to `src/debug/AndroidManifest.xml`; also gate any runtime permission request/check behind the Debug-only test-UI setting so Release cannot invoke it.
- **TLS strategy boundary:** Keep the common networking contract independent from trust-material loading. Select a Debug strategy that retains the private-CA trust manager and optional local PKCS12 key managers, and a Release strategy that uses the platform default trust manager and no bundled client identity. Preserve TLS 1.3 and standard hostname verification in both variants.
- **Release pinning:** Parse the Release base URL to obtain its HTTPS host. Add a `CertificatePinner` only when an active pin is configured; include a non-empty backup pin as an additional accepted pin. Empty pins mean system CA validation only, not active pinning. A malformed configured URL or pin should fail configuration rather than be silently accepted. Debug never applies the Release pins.
- **Packaging and UI boundary:** Keep test CA and `.p12` assets in the existing Debug source set. Guard negative-test UI using the generated BuildConfig field; Release must have that field false. Keep the existing R8 setup and `verifyReleaseCertificateAssets` task as mandatory release checks.
- **Release readiness:** A successful Release build verifies packaging and configuration only. Since the backend requires mTLS client authentication and the production identity path is out of scope, a Release login is not expected to succeed in this phase.

## Risks / Trade-offs

- **[Risk] Raising `minSdk` excludes devices on API 24–28** → **Mitigation**: Treat the API 29 floor as an explicit compatibility decision and verify the final merged manifests and APK metadata.
- **[Risk] Empty Release pin configuration can be mistaken for pinning** → **Mitigation**: Keep the condition explicit in code/docs and do not mark the Release as production-ready until approved pins and the production host are supplied and tested.
- **[Risk] Gradle property values may be malformed or contain quoting characters** → **Mitigation**: Escape values when generating BuildConfig literals and validate pin syntax before constructing the pinner.
- **[Risk] Shared UI code could still request Debug-only permission in Release** → **Mitigation**: Move the manifest permission to Debug and gate request/check logic on the Release-disabled BuildConfig flag.
- **[Risk] Debug assets may accidentally enter Release through source-set changes** → **Mitigation**: Preserve and run the APK asset scanner on Release output.

## Migration Plan

1. Update Android variant configuration and `minSdk`; keep Debug URL and mTLS test inputs unchanged.
2. Move the local-network permission into the Debug manifest and gate associated runtime code.
3. Introduce variant-selected TLS trust strategies and optional Release pin construction.
4. Add focused tests for configuration selection, no-pin behavior, active/backup pins, and Debug behavior.
5. Build Debug and Release variants; run unit tests and confirm R8 and the existing Release asset scan pass.
6. Roll back by reverting the Android Phase 1 change. Do not weaken TLS or reintroduce Debug assets into Release as a rollback workaround.

## Open Questions

- What is the final production HTTPS domain? The Release placeholder must be replaced before production use.
- Who will supply and validate the active and backup Cloudflare SPKI pins?
- Is Release ultimately for managed devices or public consumers? This determines the production client-identity and pinning policy.
