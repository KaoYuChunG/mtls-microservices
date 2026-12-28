package com.example.ordermtls.security

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.example.ordermtls.data.remote.Jwk
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.util.Base64
import java.util.Date

class JwtVerifierTest {
    private val keyPair = KeyPairGenerator.getInstance("RSA").apply {
        initialize(2048)
    }.generateKeyPair()
    private val publicKey = keyPair.public as RSAPublicKey
    private val privateKey = keyPair.private as RSAPrivateKey
    private val jwk = Jwk(
        kty = "RSA",
        kid = "test-key",
        use = "sig",
        alg = "RS256",
        n = Base64.getUrlEncoder().withoutPadding().encodeToString(publicKey.modulus.toByteArray().let {
            if (it.first() == 0.toByte()) it.copyOfRange(1, it.size) else it
        }),
        e = Base64.getUrlEncoder().withoutPadding().encodeToString(publicKey.publicExponent.toByteArray().let {
            if (it.first() == 0.toByte()) it.copyOfRange(1, it.size) else it
        }),
    )

    @Test
    fun `accepts valid RS256 token`() {
        val token = JWT.create()
            .withKeyId("test-key")
            .withIssuer("authservice")
            .withSubject("user-1")
            .withIssuedAt(Date(System.currentTimeMillis() - 1_000))
            .withExpiresAt(Date(System.currentTimeMillis() + 60_000))
            .withClaim("roles", listOf("ADMIN"))
            .sign(Algorithm.RSA256(publicKey, privateKey))

        val identity = JwtVerifier("authservice").verify(token, jwk)

        assertEquals("user-1", identity.subject)
        assertEquals(listOf("ADMIN"), identity.roles)
    }

    @Test
    fun `rejects expired token`() {
        val token = JWT.create()
            .withKeyId("test-key")
            .withIssuer("authservice")
            .withSubject("user-1")
            .withIssuedAt(Date(System.currentTimeMillis() - 120_000))
            .withExpiresAt(Date(System.currentTimeMillis() - 60_000))
            .withClaim("roles", listOf("ADMIN"))
            .sign(Algorithm.RSA256(publicKey, privateKey))

        assertThrows(com.auth0.jwt.exceptions.TokenExpiredException::class.java) {
            JwtVerifier("authservice").verify(token, jwk)
        }
    }

    @Test
    fun `rejects incorrect issuer`() {
        val token = JWT.create()
            .withKeyId("test-key")
            .withIssuer("other-service")
            .withSubject("user-1")
            .withIssuedAt(Date(System.currentTimeMillis() - 1_000))
            .withExpiresAt(Date(System.currentTimeMillis() + 60_000))
            .withClaim("roles", listOf("ADMIN"))
            .sign(Algorithm.RSA256(publicKey, privateKey))

        assertThrows(com.auth0.jwt.exceptions.InvalidClaimException::class.java) {
            JwtVerifier("authservice").verify(token, jwk)
        }
    }
}
