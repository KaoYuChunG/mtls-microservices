package com.example.ordermtls.security

import android.os.Build
import androidx.annotation.RequiresApi
import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.example.ordermtls.data.remote.Jwk
import java.math.BigInteger
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.RSAPublicKeySpec
import java.util.Base64

data class AuthenticatedIdentity(
    val subject: String,
    val roles: List<String>,
)

class JwtVerifier(
    private val expectedIssuer: String,
) {
    @RequiresApi(Build.VERSION_CODES.O)
    fun verify(token: String, jwk: Jwk): AuthenticatedIdentity {
        require(jwk.kty == "RSA")
        require(jwk.kid.isNotBlank())
        require(jwk.use == null || jwk.use == "sig")
        require(jwk.alg == null || jwk.alg == "RS256")

        val modulus = BigInteger(1, Base64.getUrlDecoder().decode(jwk.n))
        val exponent = BigInteger(1, Base64.getUrlDecoder().decode(jwk.e))
        val publicKey = KeyFactory.getInstance("RSA")
            .generatePublic(RSAPublicKeySpec(modulus, exponent)) as RSAPublicKey

        val decoded = JWT.require(Algorithm.RSA256(publicKey, null))
            .withIssuer(expectedIssuer)
            .build()
            .verify(token)

        val subject = decoded.subject?.takeIf(String::isNotBlank)
            ?: throw IllegalArgumentException("JWT subject is missing")
        val roles = decoded.getClaim("roles").asList(String::class.java)
            ?.takeIf { it.isNotEmpty() }
            ?: throw IllegalArgumentException("JWT roles are missing")

        return AuthenticatedIdentity(subject, roles)
    }
}
