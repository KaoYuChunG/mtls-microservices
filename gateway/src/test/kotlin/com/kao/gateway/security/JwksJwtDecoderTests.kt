package com.kao.gateway.security

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.http.MediaType
import org.springframework.security.oauth2.jwt.BadJwtException
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.test.web.client.MockRestServiceServer
import org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo
import org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess
import org.springframework.web.client.RestClient
import org.springframework.dao.DataAccessResourceFailureException
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey
import java.time.Instant
import java.util.Date

class JwksJwtDecoderTests {
    @Test
    fun `accepts a signed token when revocation checks are clear`() {
        val (decoder, server, store) = setupDecoder()

        val jwt = decoder.decode(signedToken())

        server.verify()
        assertEquals("jti-1", jwt.getClaimAsString("jti"))
        Mockito.verify(store).isTokenRevoked("jti-1")
        Mockito.verify(store).isCertificateRevoked("a".repeat(64), "01")
    }

    @Test
    fun `rejects a token revoked by jti`() {
        val (decoder, server, store) = setupDecoder()
        Mockito.`when`(store.isTokenRevoked("jti-1")).thenReturn(true)

        assertThrows(BadJwtException::class.java) { decoder.decode(signedToken()) }
        server.verify()
    }

    @Test
    fun `rejects a token whose client certificate is deny-listed`() {
        val (decoder, server, store) = setupDecoder()
        Mockito.`when`(store.isCertificateRevoked("a".repeat(64), "01")).thenReturn(true)

        assertThrows(BadJwtException::class.java) { decoder.decode(signedToken()) }
        server.verify()
    }

    @Test
    fun `fails closed when the revocation database is unavailable`() {
        val (decoder, server, store) = setupDecoder()
        Mockito.`when`(store.isTokenRevoked("jti-1"))
            .thenThrow(DataAccessResourceFailureException("database unavailable"))

        assertThrows(JwtException::class.java) { decoder.decode(signedToken()) }
        server.verify()
    }

    private fun setupDecoder(): Triple<JwksJwtDecoder, MockRestServiceServer, RevocationStore> {
        val keys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val publicJwk = RSAKey.Builder(keys.public as RSAPublicKey)
            .keyID("test-key")
            .keyUse(KeyUse.SIGNATURE)
            .algorithm(JWSAlgorithm.RS256)
            .build()
        val jwksUri = "https://auth.local/.well-known/jwks.json"
        val restClientBuilder = RestClient.builder().baseUrl("https://auth.local")
        val server = MockRestServiceServer.bindTo(restClientBuilder).build()
        server.expect(requestTo(jwksUri))
            .andRespond(withSuccess(JWKSet(listOf(publicJwk)).toString(), MediaType.APPLICATION_JSON))
        val store = Mockito.mock(RevocationStore::class.java)
        val decoder = JwksJwtDecoder(restClientBuilder.build(), jwksUri, "authservice", store)
        privateKey = keys.private
        return Triple(decoder, server, store)
    }

    private lateinit var privateKey: java.security.PrivateKey

    private fun signedToken(): String {
        val now = Instant.now()
        val claims = JWTClaimsSet.Builder()
            .issuer("authservice")
            .subject("user-1")
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plusSeconds(60)))
            .jwtID("jti-1")
            .claim("roles", listOf("ADMIN"))
            .claim("client_cert_sha256", "a".repeat(64))
            .claim("client_cert_serial", "01")
            .build()
        return SignedJWT(
            JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID("test-key")
                .type(JOSEObjectType.JWT)
                .build(),
            claims,
        ).apply { sign(RSASSASigner(privateKey)) }.serialize()
    }
}
