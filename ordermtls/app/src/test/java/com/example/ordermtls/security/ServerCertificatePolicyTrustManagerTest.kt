package com.example.ordermtls.security

import okhttp3.internal.tls.OkHostnameVerifier
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

class ServerCertificatePolicyTrustManagerTest {
    @Rule
    @JvmField
    val temporaryFolder = TemporaryFolder()

    @Test
    fun `accepts a valid RSA server certificate and delegates chain verification`() {
        val delegate = RecordingTrustManager()
        val manager = ServerCertificatePolicyTrustManager(delegate)

        manager.checkServerTrusted(arrayOf(certificate("valid")), "RSA")

        assertTrue(delegate.serverCertificateChecked)
    }

    @Test
    fun `rejects an undersized RSA key`() {
        assertRejected(certificate("weak", keySize = 1024))
    }

    @Test
    fun `rejects a certificate without serverAuth EKU`() {
        assertRejected(certificate("wrong-eku", extendedKeyUsage = "clientAuth"))
    }

    @Test
    fun `rejects an expired certificate`() {
        assertRejected(
            certificate(
                alias = "expired",
                startDate = "2020/01/01 00:00:00",
                validityDays = 1,
            ),
        )
    }

    @Test
    fun `rejects a certificate that is not yet valid`() {
        assertRejected(
            certificate(
                alias = "not-yet-valid",
                startDate = "2030/01/01 00:00:00",
            ),
        )
    }

    @Test
    fun `rejects an untrusted certificate chain through the platform trust manager`() {
        val delegate = RecordingTrustManager(rejectServerCertificate = true)
        val manager = ServerCertificatePolicyTrustManager(delegate)

        org.junit.Assert.assertThrows(CertificateException::class.java) {
            manager.checkServerTrusted(arrayOf(certificate("untrusted")), "RSA")
        }
        assertTrue(delegate.serverCertificateChecked)
    }

    @Test
    fun `hostname verification accepts matching SAN and rejects mismatches`() {
        val certificate = certificate("hostname")

        assertTrue(OkHostnameVerifier.verify("localhost", certificate))
        assertFalse(OkHostnameVerifier.verify("wrong.example", certificate))
    }

    private fun assertRejected(certificate: X509Certificate) {
        val delegate = RecordingTrustManager()
        val manager = ServerCertificatePolicyTrustManager(delegate)

        org.junit.Assert.assertThrows(CertificateException::class.java) {
            manager.checkServerTrusted(arrayOf(certificate), "RSA")
        }
        assertFalse(delegate.serverCertificateChecked)
    }

    private fun certificate(
        alias: String,
        keySize: Int = 2048,
        extendedKeyUsage: String = "serverAuth",
        startDate: String? = null,
        validityDays: Int = 3650,
    ): X509Certificate {
        val keyStoreFile = temporaryFolder.newFile("$alias.p12")
        keyStoreFile.delete()
        val javaHome = Path.of(System.getProperty("java.home"))
        val keytool = javaHome.resolve("bin").resolve(
            if (System.getProperty("os.name").orEmpty().startsWith("Windows", ignoreCase = true)) {
                "keytool.exe"
            } else {
                "keytool"
            },
        )
        val arguments = mutableListOf(
            keytool.toString(),
            "-genkeypair",
            "-alias", alias,
            "-keyalg", "RSA",
            "-keysize", keySize.toString(),
            "-validity", validityDays.toString(),
            "-dname", "CN=localhost",
            "-ext", "EKU=$extendedKeyUsage",
            "-ext", "SAN=DNS:localhost",
            "-storetype", "PKCS12",
            "-keystore", keyStoreFile.absolutePath,
            "-storepass", STORE_PASSWORD,
            "-keypass", STORE_PASSWORD,
            "-noprompt",
        )
        if (startDate != null) {
            arguments.addAll(1, listOf("-startdate", startDate))
        }
        val process = ProcessBuilder(arguments).redirectErrorStream(true).start()
        process.inputStream.use { it.readBytes() }
        check(process.waitFor() == 0) { "Unable to generate a temporary server certificate" }

        return KeyStore.getInstance("PKCS12").run {
            Files.newInputStream(keyStoreFile.toPath()).use { load(it, STORE_PASSWORD.toCharArray()) }
            getCertificate(alias) as X509Certificate
        }
    }

    private class RecordingTrustManager(
        private val rejectServerCertificate: Boolean = false,
    ) : X509TrustManager {
        var serverCertificateChecked = false

        override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) = Unit

        override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
            serverCertificateChecked = true
            if (rejectServerCertificate) throw CertificateException("untrusted")
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
    }

    private companion object {
        const val STORE_PASSWORD = "temporary-test-only"
    }
}
