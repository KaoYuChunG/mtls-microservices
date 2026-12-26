import unittest

from security_scan import scan_text


class SecurityScanTests(unittest.TestCase):
    def assert_rule_detected_without_secret_output(self, rule: str, source: str) -> None:
        findings = scan_text("fixture.conf", source)
        self.assertIn(rule, findings)
        self.assertNotIn("fixture-secret-value", "\n".join(findings))

    def test_detects_hardcoded_password_without_printing_value(self) -> None:
        self.assert_rule_detected_without_secret_output(
            "hardcoded-credential",
            'AUTH_PASSWORD: "fixture-secret-value"',
        )

    def test_allows_environment_variable_password_references(self) -> None:
        source = (
            'AUTH_PASSWORD="$AUTH_PASSWORD"\n'
            ': "${MTLS_TEST_PASSWORD:?Export MTLS_TEST_PASSWORD before running this test}"\n'
            'python3 -c \'print({"password": os.environ["AUTH_PASSWORD"]})\''
        )
        self.assertEqual([], scan_text("fixture.sh", source))

    def test_detects_private_key_pem_block_without_printing_material(self) -> None:
        self.assert_rule_detected_without_secret_output(
            "private-key-material",
            "-----BEGIN PRIVATE KEY-----\nfixture-secret-value\n-----END PRIVATE KEY-----",
        )

    def test_detects_trust_all_and_hostname_bypass(self) -> None:
        self.assertIn("trust-all", scan_text("fixture.kt", "val trustAll = true"))
        self.assertIn(
            "hostname-verification-bypass",
            scan_text("fixture.kt", "hostnameVerifier = HostnameVerifier { _, _ -> true }"),
        )

    def test_detects_cleartext_http(self) -> None:
        self.assertIn("cleartext-http", scan_text("fixture.yaml", "backend: http://service.local"))

    def test_allows_https_and_android_xml_namespace(self) -> None:
        self.assertEqual([], scan_text("fixture.kt", "https://service.local"))
        self.assertEqual(
            [],
            scan_text("fixture.xml", 'xmlns:android="http://schemas.android.com/apk/res/android"'),
        )

    def test_detects_sensitive_value_logging(self) -> None:
        self.assertIn(
            "sensitive-value-logging",
            scan_text("fixture.kt", 'logger.info("token=$accessToken")'),
        )
        self.assertIn(
            "ssl-body-logging",
            scan_text("fixture.kt", "logging.level = HttpLoggingInterceptor.Level.BODY"),
        )


if __name__ == "__main__":
    unittest.main()
