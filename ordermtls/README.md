# Android mTLS client

## Build variants

The Debug variant keeps the local backend URL, private test CA, PKCS12 client
identity, and negative-test controls. These assets and the
`ACCESS_LOCAL_NETWORK` permission are Debug-only.

The Release variant uses the `RELEASE_BASE_URL` Gradle property or environment
variable and defaults to `https://api.example.com`. Set optional
`SPKI_PIN_ACTIVE` and `SPKI_PIN_BACKUP` Gradle properties or environment
variables to configure OkHttp SHA-256 pins (for example, `sha256/<base64>`).
The Debug variant may omit pins. Release builds require a non-empty active
pin and reject malformed active/backup SHA-256 SPKI pins during the Gradle
build. UAT Android builds must use the same `PINNING_REQUIRED=true` policy
with `UAT_SPKI_PIN_ACTIVE` and optional `UAT_SPKI_PIN_BACKUP`. Both UAT and
Release have dedicated build-time pin validation and artifact scans. CI uses
a syntactically valid test pin only to compile/package variants; that output
is not a deployable artifact. Supply real, independently verified pins before
distributing UAT or Release builds.

Release does not load the Debug test CA or client certificate. The current
backend requires a client certificate, so Release authentication is expected to
remain unavailable until a production client-identity enrollment path is
approved and implemented.

Build and validate all Android environments with syntactically valid,
non-deployable test pins:

```bash
./gradlew --no-configuration-cache \
  -PSPKI_PIN_ACTIVE=sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
  -PUAT_SPKI_PIN_ACTIVE=sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
  :app:testDebugUnitTest :app:compileUatSources \
  :app:assembleDebug :app:assembleUat :app:assembleRelease
```

The all-zero pin is only a build/test fixture, not a real certificate pin.
Debug builds also pass without either pin. `assembleUat`, `bundleUat`,
`assembleRelease`, and `bundleRelease` fail if their required active pin is
missing or malformed.
