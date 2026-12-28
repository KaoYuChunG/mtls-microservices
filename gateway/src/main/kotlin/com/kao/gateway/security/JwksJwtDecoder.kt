package com.kao.gateway.security

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jwt.SignedJWT
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Profile
import org.springframework.http.MediaType
import org.springframework.security.oauth2.jwt.BadJwtException
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.jwt.JwtException
import org.springframework.web.client.RestClient
import java.time.Duration
import java.time.Instant
import java.util.Date

@Configuration
class JwksJwtDecoderConfiguration {
    @Bean
    @Profile("!test")
    fun jwtDecoder(
        @Qualifier("authRestClient") restClient: RestClient,
        @Value("\${gateway.jwt.jwks-uri}") jwksUri: String,
        @Value("\${gateway.jwt.issuer}") issuer: String,
        revocationStore: RevocationStore,
    ): JwtDecoder = JwksJwtDecoder(restClient, jwksUri, issuer, revocationStore)

    @Bean
    @Profile("test")
    fun testJwtDecoder(): JwtDecoder = JwtDecoder {
        throw BadJwtException("JWT decoder is disabled in the test profile")
    }
}

class JwksJwtDecoder(
    private val restClient: RestClient,
    private val jwksUri: String,
    private val expectedIssuer: String,
    private val revocationStore: RevocationStore,
) : JwtDecoder {
    private data class CachedKeys(
        val keys: List<RSAKey>,
        val fetchedAt: Instant,
    )

    @Volatile
    private var cache: CachedKeys? = null

    override fun decode(token: String): Jwt {
        val signedJwt = try {
            SignedJWT.parse(token)
        } catch (exception: Exception) {
            throw BadJwtException("Malformed JWT", exception)
        }
        if (signedJwt.header.algorithm != JWSAlgorithm.RS256) {
            throw BadJwtException("Only RS256 JWTs are accepted")
        }
        val keyId = signedJwt.header.keyID?.takeIf(String::isNotBlank)
            ?: throw BadJwtException("JWT kid is missing")
        val jwk = findKey(keyId)
        if (!signedJwt.verify(RSASSAVerifier(jwk.toRSAPublicKey()))) {
            throw BadJwtException("JWT signature is invalid")
        }

        val claims = try {
            signedJwt.jwtClaimsSet
        } catch (exception: Exception) {
            throw BadJwtException("JWT claims are malformed", exception)
        }
        val issuedAt = claims.issueTime?.toInstant()
            ?: throw BadJwtException("JWT iat is missing")
        val expiresAt = claims.expirationTime?.toInstant()
            ?: throw BadJwtException("JWT exp is missing")
        val subject = claims.subject?.takeIf(String::isNotBlank)
            ?: throw BadJwtException("JWT sub is missing")
        val jti = claims.jwtid?.takeIf(String::isNotBlank)
            ?: throw BadJwtException("JWT jti is missing")
        val certificateFingerprint = claims.getStringClaim("client_cert_sha256")
            ?.lowercase()
            ?.takeIf { it.matches(Regex("[0-9a-f]{64}")) }
            ?: throw BadJwtException("JWT client certificate identity is missing")
        val certificateSerial = claims.getStringClaim("client_cert_serial")
            ?.lowercase()
            ?.takeIf { it.matches(Regex("[0-9a-f]+")) }
            ?: throw BadJwtException("JWT client certificate identity is missing")
        if (claims.issuer != expectedIssuer) {
            throw BadJwtException("JWT issuer is invalid")
        }
        val now = Instant.now()
        if (!expiresAt.isAfter(now) || issuedAt.isAfter(now.plusSeconds(60))) {
            throw BadJwtException("JWT is expired or has an invalid issued-at time")
        }
        val isRevoked = try {
            revocationStore.isTokenRevoked(jti) ||
                revocationStore.isCertificateRevoked(certificateFingerprint, certificateSerial)
        } catch (exception: org.springframework.dao.DataAccessException) {
            throw JwtException("Unable to verify token revocation state", exception)
        }
        if (isRevoked) throw BadJwtException("JWT or its client certificate has been revoked")
        val roles = try {
            claims.getStringListClaim("roles")
        } catch (exception: Exception) {
            throw BadJwtException("JWT roles claim is invalid", exception)
        }?.filter(String::isNotBlank)?.distinct()
            ?.takeIf(List<String>::isNotEmpty)
            ?: throw BadJwtException("JWT roles are missing")
        val typ = signedJwt.header.type?.type
            ?.takeIf { it.isNotBlank() }
            ?: throw BadJwtException("JWT typ header is missing")

        return Jwt.withTokenValue(token)
            .header("alg", JWSAlgorithm.RS256.name)
            .header("kid", keyId)
            .header("typ", typ)
            .issuer(claims.issuer)
            .subject(subject)
            .issuedAt(Date.from(issuedAt).toInstant())
            .expiresAt(Date.from(expiresAt).toInstant())
            .claim("roles", roles)
            .claim("jti", jti)
            .claim("client_cert_sha256", certificateFingerprint)
            .claim("client_cert_serial", certificateSerial)
            .build()
    }

    private fun findKey(keyId: String): RSAKey {
        val current = cache
        if (current != null && Duration.between(current.fetchedAt, Instant.now()) < CACHE_DURATION) {
            current.keys.firstOrNull { it.keyID == keyId }?.let { return it }
        }

        synchronized(this) {
            val latest = cache
            if (latest != null && Duration.between(latest.fetchedAt, Instant.now()) < CACHE_DURATION) {
                latest.keys.firstOrNull { it.keyID == keyId }?.let { return it }
            }

            val refreshed = fetchKeys()
            cache = refreshed
            return refreshed.keys.firstOrNull { it.keyID == keyId }
                ?: throw BadJwtException("No trusted JWKS key matches JWT kid")
        }
    }

    private fun fetchKeys(): CachedKeys {
        val document = try {
            restClient.get()
                .uri(jwksUri)
                .accept(MediaType.APPLICATION_JSON)
                .retrieve()
                .body(String::class.java)
                ?: throw JwtException("JWKS response is empty")
        } catch (exception: Exception) {
            throw JwtException("Unable to retrieve JWKS over mTLS", exception)
        }

        val keys = try {
            JWKSet.parse(document).keys
                .filterIsInstance<RSAKey>()
                .filter { it.keyID.isNotBlank() && (it.algorithm == null || it.algorithm == JWSAlgorithm.RS256) }
                .filter { it.modulus != null && it.publicExponent != null }
                .filter { it.keyUse == null || it.keyUse == KeyUse.SIGNATURE }
        } catch (exception: Exception) {
            throw JwtException("...", exception)
        }
        if (keys.isEmpty()) throw JwtException("JWKS contains no usable RSA signing key")
        return CachedKeys(keys, Instant.now())
    }

    companion object {
        private val CACHE_DURATION = Duration.ofMinutes(5)
    }
}
