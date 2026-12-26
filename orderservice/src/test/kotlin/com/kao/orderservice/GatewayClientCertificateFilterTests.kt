package com.kao.orderservice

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
    fun `accepts a configured Gateway URI SAN on a protected order path`() {
        val (_, response, chain) = invokeFilter(
            requestUri = "/api/orders/protected",
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/gateway",
        )

        assertEquals(200, response.status)
        assertTrue(chain.invoked)
    }

    @Test
    fun `rejects a protected order request without a client certificate`() {
        val (_, response, chain) = invokeFilter(
            requestUri = "/api/orders/protected",
            allowedUris = "spiffe://local/gateway",
            certificateUri = null,
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `rejects an unconfigured Gateway URI SAN`() {
        val (_, response, chain) = invokeFilter(
            requestUri = "/api/orders/protected",
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/other",
        )

        assertEquals(403, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `accepts either URI SAN during identity rotation`() {
        val (_, response, chain) = invokeFilter(
            requestUri = "/api/orders/protected",
            allowedUris = "spiffe://local/gateway;spiffe://prod/gateway-v2",
            certificateUri = "spiffe://prod/gateway-v2",
        )

        assertEquals(200, response.status)
        assertTrue(chain.invoked)
    }

    @Test
    fun `does not require Gateway identity on other paths`() {
        val (_, response, chain) = invokeFilter(
            requestUri = "/actuator/health",
            allowedUris = "spiffe://local/gateway",
            certificateUri = null,
        )

        assertEquals(200, response.status)
        assertTrue(chain.invoked)
    }

    @Test
    fun `rejects an RSA key below the minimum size`() {
        val (_, response, chain) = invokeFilter(
            requestUri = "/api/orders/protected",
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
            requestUri = "/api/orders/protected",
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
            requestUri = "/api/orders/protected",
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
            requestUri = "/api/orders/protected",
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
            requestUri = "/api/orders/protected",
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
            requestUri = "/api/orders/protected",
            allowedUris = "spiffe://local/gateway",
            certificateUri = "spiffe://local/gateway",
            revocationUnavailable = true,
        )

        assertEquals(503, response.status)
        assertFalse(chain.invoked)
    }

    private fun invokeFilter(
        requestUri: String,
        allowedUris: String,
        certificateUri: String?,
        keyBits: Int = 2048,
        clientAuthEku: Boolean = true,
        expired: Boolean = false,
        notYetValid: Boolean = false,
        revoked: Boolean = false,
        revocationUnavailable: Boolean = false,
    ): Triple<MockHttpServletRequest, MockHttpServletResponse, RecordingFilterChain> {
        val request = MockHttpServletRequest().apply { setRequestURI(requestUri) }
        if (certificateUri != null) {
            val publicKey = KeyPairGenerator.getInstance("RSA").apply { initialize(keyBits) }
                .generateKeyPair().public as RSAPublicKey
            val certificate = Mockito.mock(X509Certificate::class.java).also {
                Mockito.`when`(it.publicKey).thenReturn(publicKey)
                Mockito.`when`(it.encoded).thenReturn(byteArrayOf(1, 2, 3))
                Mockito.`when`(it.serialNumber).thenReturn(BigInteger.ONE)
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
        GatewayClientCertificateFilter(allowedUris, revocationStore).doFilter(request, response, chain)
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
