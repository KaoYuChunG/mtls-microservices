package com.kao.gateway.security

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

class InboundClientCertificateFilterTests {
    @Test
    fun `accepts a valid RSA client certificate with an allowed URI SAN`() {
        val (_, response, chain) = invokeFilter("spiffe://local/android-test-client")

        assertEquals(200, response.status)
        assertTrue(chain.invoked)
    }

    @Test
    fun `rejects missing certificate`() {
        val (_, response, chain) = invokeFilter(certificateUri = null)

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects URI SAN not present in the allowlist`() {
        val (_, response, chain) = invokeFilter("spiffe://local/unknown")

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects undersized RSA client certificate`() {
        val (_, response, chain) = invokeFilter(
            certificateUri = "spiffe://local/android-test-client",
            keyBits = 1024,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects client certificate without client authentication EKU`() {
        val (_, response, chain) = invokeFilter(
            certificateUri = "spiffe://local/android-test-client",
            clientAuthEku = false,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects expired client certificate`() {
        val (_, response, chain) = invokeFilter(
            certificateUri = "spiffe://local/android-test-client",
            expired = true,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects a client certificate that is not yet valid`() {
        val (_, response, chain) = invokeFilter(
            certificateUri = "spiffe://local/android-test-client",
            notYetValid = true,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects a deny-listed certificate`() {
        val (_, response, chain) = invokeFilter(
            certificateUri = "spiffe://local/android-test-client",
            revoked = true,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `fails closed when revocation state is unavailable`() {
        val (_, response, chain) = invokeFilter(
            certificateUri = "spiffe://local/android-test-client",
            revocationUnavailable = true,
        )

        assertEquals(503, response.status)
        assertFalse(chain.invoked)
    }

    private fun invokeFilter(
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
            val publicKey = KeyPairGenerator.getInstance("RSA").apply { initialize(keyBits) }
                .generateKeyPair().public as RSAPublicKey
            val certificate = Mockito.mock(X509Certificate::class.java).also {
                Mockito.`when`(it.encoded).thenReturn(byteArrayOf(1, 2, 3))
                Mockito.`when`(it.serialNumber).thenReturn(BigInteger.ONE)
                Mockito.`when`(it.publicKey).thenReturn(publicKey)
                Mockito.`when`(it.extendedKeyUsage)
                    .thenReturn(
                        if (clientAuthEku) listOf("1.3.6.1.5.5.7.3.2")
                        else listOf("1.3.6.1.5.5.7.3.1"),
                    )
                Mockito.`when`(it.subjectAlternativeNames)
                    .thenReturn(listOf(listOf(6, certificateUri)))
                if (expired) Mockito.doThrow(CertificateExpiredException()).`when`(it).checkValidity()
                if (notYetValid) Mockito.doThrow(CertificateNotYetValidException()).`when`(it).checkValidity()
            }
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
        InboundClientCertificateFilter("spiffe://local/android-test-client", revocationStore)
            .doFilter(request, response, chain)
        return Triple(request, response, chain)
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
