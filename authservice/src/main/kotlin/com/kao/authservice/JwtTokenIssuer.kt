package com.kao.authservice

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import java.time.Instant
import java.util.Date

data class IssuedAccessToken(
    val value: String,
    val expiresIn: Long,
)

class JwtTokenIssuer(
    private val signingKey: SigningKeyMaterial,
    private val properties: AuthProperties.Jwt,
    private val revocationStore: RevocationStore,
) {
    init {
        require(properties.issuer.isNotBlank()) { "Configure auth.jwt.issuer" }
        require(properties.expirationSeconds > 0) { "auth.jwt.expiration-seconds must be positive" }
    }

    fun issue(
        user: AuthenticatedUser,
        clientCertificate: CertificateIdentity,
        jti: String,
    ): IssuedAccessToken {
        val issuedAt = Instant.now()
        val expiresAt = issuedAt.plusSeconds(properties.expirationSeconds)
        val claims = JWTClaimsSet.Builder()
            .issuer(properties.issuer)
            .subject(user.id)
            .issueTime(Date.from(issuedAt))
            .expirationTime(Date.from(expiresAt))
            .jwtID(jti)
            .claim("roles", user.roles)
            .claim("client_cert_sha256", clientCertificate.fingerprintSha256)
            .claim("client_cert_serial", clientCertificate.serialNumber)
            .build()
        val header = JWSHeader.Builder(JWSAlgorithm.RS256)
            .keyID(signingKey.keyId)
            .type(JOSEObjectType.JWT)
            .build()
        val signedJwt = SignedJWT(header, claims)
        signedJwt.sign(RSASSASigner(signingKey.privateKey))
        revocationStore.recordIssuedSession(
            jti,
            user.id,
            clientCertificate.fingerprintSha256,
            clientCertificate.serialNumber,
            expiresAt,
        )

        return IssuedAccessToken(signedJwt.serialize(), properties.expirationSeconds)
    }
}
