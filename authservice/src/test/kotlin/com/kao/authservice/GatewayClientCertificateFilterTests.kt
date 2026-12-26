package com.kao.authservice

import jakarta.servlet.FilterChain
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse
import java.security.KeyPairGenerator
import java.math.BigInteger
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import org.springframework.dao.DataAccessResourceFailureException

class GatewayClientCertificateFilterTests {
    @Test
    fun `accepts a configured Gateway URI SAN`() {
        val (request, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/gateway",
        )

        assertEquals(200, response.status)
        assertTrue(chain.invoked)
    }

    @Test
    fun `rejects a request without a client certificate`() {
        val (_, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway",
            certificateUri = null,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects a certificate with an unconfigured URI SAN`() {
        val (_, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/other",
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `accepts either URI SAN during identity rotation`() {
        val (_, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway;spiffe://prod/gateway-v2",
            certificateUri = "spiffe://prod/gateway-v2",
        )

        assertEquals(200, response.status)
        assertTrue(chain.invoked)
    }

    @Test
    fun `rejects an RSA key below the minimum size`() {
        val (_, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/gateway",
            keyBits = 1024,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects a certificate without client authentication EKU`() {
        val (_, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/gateway",
            clientAuthEku = false,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects an expired certificate`() {
        val (_, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/gateway",
            expired = true,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects a certificate that is not yet valid`() {
        val (_, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/gateway",
            notYetValid = true,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects a deny-listed Gateway certificate`() {
        val (_, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/gateway",
            revoked = true,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `fails closed when revocation state is unavailable`() {
        val (_, response, chain) = invokeFilter(
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/gateway",
            revocationUnavailable = true,
        )

        assertEquals(503, response.status)
        assertFalse(chain.invoked)
    }

    private fun invokeFilter(
        allowedUris: String,
        certificateUri: String?,
        keyBits: Int = 2048,
        clientAuthEku: Boolean = true,
        expired: Boolean = false,
        notYetValid: Boolean = false,
        revoked: Boolean = false,
        revocationUnavailable: Boolean = false,
    ): Triple<MockHttpServletRequest, MockHttpServletResponse, RecordingFilterChain> {
        val request = MockHttpServletRequest()
        if (certificateUri != null) {
            val certificate = mockClientCertificate(certificateUri, keyBits, clientAuthEku, expired, notYetValid)
            Mockito.`when`(certificate.subjectAlternativeNames)
                .thenReturn(listOf(listOf(6, certificateUri)))
            request.setAttribute("jakarta.servlet.request.X509Certificate", arrayOf(certificate))
        }

        val response = MockHttpServletResponse()
        val chain = RecordingFilterChain()
        val revocationStore = Mockito.mock(RevocationStore::class.java)
        Mockito.`when`(revocationStore.isCertificateRevoked(Mockito.anyString(), Mockito.anyString()))
            .thenReturn(revoked)
        if (revocationUnavailable) {
            Mockito.`when`(revocationStore.isCertificateRevoked(Mockito.anyString(), Mockito.anyString()))
                .thenThrow(DataAccessResourceFailureException("database unavailable"))
        }
        GatewayClientCertificateFilter(allowedUris, revocationStore).doFilter(request, response, chain)
        return Triple(request, response, chain)
    }

    private fun mockClientCertificate(
        certificateUri: String,
        keyBits: Int,
        clientAuthEku: Boolean,
        expired: Boolean,
        notYetValid: Boolean,
    ): X509Certificate {
        val publicKey = KeyPairGenerator.getInstance("RSA").apply { initialize(keyBits) }
            .generateKeyPair().public as RSAPublicKey
        return Mockito.mock(X509Certificate::class.java).also { certificate ->
            Mockito.`when`(certificate.encoded).thenReturn(byteArrayOf(1, 2, 3))
            Mockito.`when`(certificate.serialNumber).thenReturn(BigInteger.ONE)
            Mockito.`when`(certificate.publicKey).thenReturn(publicKey)
            Mockito.`when`(certificate.extendedKeyUsage)
                .thenReturn(if (clientAuthEku) listOf("1.3.6.1.5.5.7.3.2") else listOf("1.3.6.1.5.5.7.3.1"))
            Mockito.`when`(certificate.subjectAlternativeNames)
                .thenReturn(listOf(listOf(6, certificateUri)))
            if (expired) {
                Mockito.doThrow(CertificateExpiredException()).`when`(certificate).checkValidity()
            }
            if (notYetValid) {
                Mockito.doThrow(CertificateNotYetValidException()).`when`(certificate).checkValidity()
            }
        }
    }

    private class RecordingFilterChain : FilterChain {
        var invoked = false

        override fun doFilter(
            request: jakarta.servlet.ServletRequest,
            response: jakarta.servlet.ServletResponse,
        ) {
            invoked = true
        }
    }
}
