package com.kao.gateway.security

import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import java.security.KeyPairGenerator
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import javax.net.ssl.X509TrustManager

class ServerCertificatePolicyTrustManagerTests {
    @Test
    fun `accepts a valid RSA server certificate with serverAuth EKU`() {
        val delegate = Mockito.mock(X509TrustManager::class.java)
        val manager = ServerCertificatePolicyTrustManager(delegate)

        manager.checkServerTrusted(arrayOf(serverCertificate()), "RSA")

        Mockito.verify(delegate).checkServerTrusted(Mockito.any(), Mockito.eq("RSA"))
    }

    @Test
    fun `rejects an undersized RSA server certificate before chain delegation`() {
        val delegate = Mockito.mock(X509TrustManager::class.java)
        val manager = ServerCertificatePolicyTrustManager(delegate)

        assertThrows(CertificateException::class.java) {
            manager.checkServerTrusted(arrayOf(serverCertificate(keyBits = 1024)), "RSA")
        }
        Mockito.verifyNoInteractions(delegate)
    }

    @Test
    fun `rejects a server certificate without serverAuth EKU`() {
        val delegate = Mockito.mock(X509TrustManager::class.java)
        val manager = ServerCertificatePolicyTrustManager(delegate)

        assertThrows(CertificateException::class.java) {
            manager.checkServerTrusted(arrayOf(serverCertificate(serverAuthEku = false)), "RSA")
        }
        Mockito.verifyNoInteractions(delegate)
    }

    @Test
    fun `rejects an expired server certificate`() {
        val delegate = Mockito.mock(X509TrustManager::class.java)
        val manager = ServerCertificatePolicyTrustManager(delegate)

        assertThrows(CertificateException::class.java) {
            manager.checkServerTrusted(arrayOf(serverCertificate(expired = true)), "RSA")
        }
        Mockito.verifyNoInteractions(delegate)
    }

    @Test
    fun `rejects a server certificate that is not yet valid`() {
        val delegate = Mockito.mock(X509TrustManager::class.java)
        val manager = ServerCertificatePolicyTrustManager(delegate)

        assertThrows(CertificateException::class.java) {
            manager.checkServerTrusted(arrayOf(serverCertificate(notYetValid = true)), "RSA")
        }
        Mockito.verifyNoInteractions(delegate)
    }

    private fun serverCertificate(
        keyBits: Int = 2048,
        serverAuthEku: Boolean = true,
        expired: Boolean = false,
        notYetValid: Boolean = false,
    ): X509Certificate {
        val publicKey = KeyPairGenerator.getInstance("RSA").apply { initialize(keyBits) }
            .generateKeyPair().public as RSAPublicKey
        return Mockito.mock(X509Certificate::class.java).also { certificate ->
            Mockito.`when`(certificate.publicKey).thenReturn(publicKey)
            Mockito.`when`(certificate.extendedKeyUsage)
                .thenReturn(if (serverAuthEku) listOf("1.3.6.1.5.5.7.3.1") else listOf("1.3.6.1.5.5.7.3.2"))
            if (expired) Mockito.doThrow(CertificateExpiredException()).`when`(certificate).checkValidity()
            if (notYetValid) Mockito.doThrow(CertificateNotYetValidException()).`when`(certificate).checkValidity()
        }
    }
}
