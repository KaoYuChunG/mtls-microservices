package com.kao.gateway.security

import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Profile
import org.springframework.jdbc.core.JdbcTemplate
import com.zaxxer.hikari.HikariDataSource
import java.time.Instant
import java.security.MessageDigest
import java.security.cert.X509Certificate
import javax.sql.DataSource

interface RevocationStore {
    fun isCertificateRevoked(fingerprintSha256: String, serialNumber: String): Boolean
    fun isTokenRevoked(jti: String): Boolean
    fun recordIssuedSession(
        jti: String,
        userId: String,
        fingerprintSha256: String,
        serialNumber: String,
        expiresAt: Instant,
    )
}

data class CertificateIdentity(
    val fingerprintSha256: String,
    val serialNumber: String,
) {
    companion object {
        fun from(certificate: X509Certificate): CertificateIdentity = CertificateIdentity(
            fingerprintSha256 = MessageDigest.getInstance("SHA-256")
                .digest(certificate.encoded)
                .joinToString("") { "%02x".format(it.toInt() and 0xff) },
            serialNumber = certificate.serialNumber.toString(16).lowercase(),
        )
    }
}

class JdbcRevocationStore(private val jdbcTemplate: JdbcTemplate) : RevocationStore {
    override fun isCertificateRevoked(fingerprintSha256: String, serialNumber: String): Boolean =
        jdbcTemplate.queryForObject(
            """
            SELECT EXISTS (
                SELECT 1 FROM certificate_denylist
                WHERE fingerprint_sha256 = ? OR serial_number = ?
            )
            """.trimIndent(),
            Boolean::class.java,
            fingerprintSha256.lowercase(),
            serialNumber.lowercase(),
        ) ?: error("Certificate revocation query returned no result")

    override fun isTokenRevoked(jti: String): Boolean =
        jdbcTemplate.queryForObject(
            "SELECT EXISTS (SELECT 1 FROM revoked_jwts WHERE jti = ?)",
            Boolean::class.java,
            jti,
        ) ?: error("Token revocation query returned no result")

    override fun recordIssuedSession(
        jti: String,
        userId: String,
        fingerprintSha256: String,
        serialNumber: String,
        expiresAt: Instant,
    ) {
        jdbcTemplate.update(
            """
            INSERT INTO issued_sessions (
                jti, user_id, certificate_fingerprint_sha256, certificate_serial_number, expires_at
            ) VALUES (?, ?, ?, ?, ?)
            """.trimIndent(),
            jti,
            userId,
            fingerprintSha256.lowercase(),
            serialNumber.lowercase(),
            java.sql.Timestamp.from(expiresAt),
        )
    }
}

@Configuration
@Profile("!test")
class RevocationStoreConfiguration {
    @Bean
    fun revocationDataSource(
        @Value("\${revocation.database.url}") url: String,
        @Value("\${revocation.database.username}") username: String,
        @Value("\${revocation.database.password}") password: String,
    ): DataSource = HikariDataSource().apply {
        jdbcUrl = url
        this.username = username
        this.password = password
        driverClassName = "org.postgresql.Driver"
        maximumPoolSize = 10
        connectionTimeout = 3_000
    }

    @Bean
    fun revocationStore(dataSource: DataSource): RevocationStore =
        JdbcRevocationStore(JdbcTemplate(dataSource))
}

@Configuration
@Profile("test")
class TestRevocationStoreConfiguration {
    @Bean
    fun testRevocationStore(): RevocationStore = object : RevocationStore {
        override fun isCertificateRevoked(fingerprintSha256: String, serialNumber: String) = false
        override fun isTokenRevoked(jti: String) = false
        override fun recordIssuedSession(
            jti: String,
            userId: String,
            fingerprintSha256: String,
            serialNumber: String,
            expiresAt: Instant,
        ) = Unit
    }
}
