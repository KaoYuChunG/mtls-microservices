package com.kao.gateway.proxy

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.http.HttpStatus
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.web.client.ResourceAccessException
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import org.springframework.mock.web.MockHttpServletRequest
import com.kao.gateway.security.CertificateIdentity
import tools.jackson.databind.ObjectMapper
import java.time.Instant
import javax.net.ssl.SSLHandshakeException

class ProxyControllerFailureTests {
    @Test
    fun `login returns service unavailable when Auth Service is unreachable`() {
        val restClient = Mockito.mock(RestClient::class.java)
        Mockito.`when`(restClient.post())
            .thenThrow(RestClientException("Auth Service unavailable"))

        val request = MockHttpServletRequest().apply {
            setAttribute(
                "gateway.clientCertificateIdentity",
                CertificateIdentity("a".repeat(64), "01"),
            )
        }
        val response = AuthProxyController(restClient, ObjectMapper())
            .login("""{"username":"admin","password":"secret"}""", request)

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, response.statusCode)
    }

    @Test
    fun `JWKS returns service unavailable when Auth Service is unreachable`() {
        val restClient = Mockito.mock(RestClient::class.java)
        Mockito.`when`(restClient.get())
            .thenThrow(RestClientException("Auth Service unavailable"))

        val response = AuthProxyController(restClient, ObjectMapper()).jwks()

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, response.statusCode)
    }

    @Test
    fun `login rejects PKCS12 passwords in nested request fields without forwarding`() {
        val restClient = Mockito.mock(RestClient::class.java)
        val request = MockHttpServletRequest().apply {
            setAttribute(
                "gateway.clientCertificateIdentity",
                CertificateIdentity("a".repeat(64), "01"),
            )
        }
        val sensitiveValue = "local-p12-secret"

        val response = AuthProxyController(restClient, ObjectMapper()).login(
            """{"username":"admin","password":"login-secret","credentials":{"p12Password":"$sensitiveValue"}}""",
            request,
        )

        assertEquals(HttpStatus.BAD_REQUEST, response.statusCode)
        org.junit.jupiter.api.Assertions.assertFalse(response.body.orEmpty().contains(sensitiveValue))
        Mockito.verifyNoInteractions(restClient)
    }

    @Test
    fun `protected order returns service unavailable when upstream TLS validation fails`() {
        val restClient = Mockito.mock(RestClient::class.java)
        Mockito.`when`(restClient.get())
            .thenThrow(ResourceAccessException("Order Service TLS handshake failed", SSLHandshakeException("untrusted certificate")))
        val now = Instant.now()
        val jwt = Jwt.withTokenValue("test-token")
            .header("alg", "RS256")
            .subject("user-1")
            .issuedAt(now)
            .expiresAt(now.plusSeconds(60))
            .claim("roles", listOf("ADMIN"))
            .build()

        val response = OrderProxyController(restClient).protectedOrder(jwt)

        assertEquals(HttpStatus.SERVICE_UNAVAILABLE, response.statusCode)
    }
}
