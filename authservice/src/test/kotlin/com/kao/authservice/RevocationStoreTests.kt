package com.kao.authservice

import org.h2.jdbcx.JdbcDataSource
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.jdbc.core.JdbcTemplate
import java.time.Instant

class RevocationStoreTests {
    @Test
    fun `stores issued sessions and checks fingerprint serial and jti revocations`() {
        val jdbc = JdbcTemplate(JdbcDataSource().apply {
            setURL("jdbc:h2:mem:revocation-store;DB_CLOSE_DELAY=-1")
        })
        jdbc.execute(
            """
            CREATE TABLE certificate_denylist (
                fingerprint_sha256 CHAR(64),
                serial_number VARCHAR(128)
            )
            """.trimIndent(),
        )
        jdbc.execute("CREATE TABLE revoked_jwts (jti VARCHAR(128) PRIMARY KEY)")
        jdbc.execute(
            """
            CREATE TABLE issued_sessions (
                jti VARCHAR(128) PRIMARY KEY,
                user_id VARCHAR(128) NOT NULL,
                certificate_fingerprint_sha256 CHAR(64) NOT NULL,
                certificate_serial_number VARCHAR(128) NOT NULL,
                expires_at TIMESTAMP WITH TIME ZONE NOT NULL
            )
            """.trimIndent(),
        )
        val store = JdbcRevocationStore(jdbc)
        val fingerprint = "a".repeat(64)

        assertFalse(store.isCertificateRevoked(fingerprint, "01"))
        store.recordIssuedSession("jti-1", "user-1", fingerprint, "01", Instant.now().plusSeconds(900))
        assertEquals(
            "user-1",
            jdbc.queryForObject("SELECT user_id FROM issued_sessions WHERE jti = 'jti-1'", String::class.java),
        )

        jdbc.update(
            "INSERT INTO certificate_denylist (fingerprint_sha256, serial_number) VALUES (?, ?)",
            fingerprint,
            null,
        )
        assertTrue(store.isCertificateRevoked(fingerprint.uppercase(), "02"))
        assertFalse(store.isCertificateRevoked("b".repeat(64), "02"))
        jdbc.update(
            "INSERT INTO certificate_denylist (fingerprint_sha256, serial_number) VALUES (?, ?)",
            null,
            "02",
        )
        assertTrue(store.isCertificateRevoked("b".repeat(64), "02"))

        jdbc.update("INSERT INTO revoked_jwts (jti) VALUES (?)", "jti-1")
        assertTrue(store.isTokenRevoked("jti-1"))
        assertFalse(store.isTokenRevoked("jti-2"))
    }
}
