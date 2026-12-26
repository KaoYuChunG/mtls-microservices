package com.example.ordermtls.security

import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class ReleaseCertificatePinningTest {
    private val activePin = pin(ByteArray(32) { 1 })
    private val backupPin = pin(ByteArray(32) { 2 })

    @Test
    fun `uses only the active pin when no backup is configured`() {
        val resolved = ReleaseCertificatePinning.resolve(
            "https://api.example.com",
            activePin,
            null,
        )

        assertEquals("api.example.com", resolved?.host)
        assertEquals(listOf(activePin), resolved?.values)
    }

    @Test
    fun `applies active and backup pins to the configured host`() {
        val resolved = ReleaseCertificatePinning.resolve(
            "https://api.example.com/v1",
            activePin,
            backupPin,
        )

        assertEquals("api.example.com", resolved?.host)
        assertEquals(listOf(activePin, backupPin), resolved?.values)
        assertEquals(2, resolved?.certificatePinner?.pins?.size)
    }

    @Test
    fun `does not enable pinning when the active pin is empty`() {
        assertNull(ReleaseCertificatePinning.resolve("https://api.example.com", "", backupPin))
    }

    @Test
    fun `development does not require a backup pin or active pin`() {
        assertNull(
            ReleaseCertificatePinning.resolve(
                "https://api.example.com",
                "",
                "not-a-sha256-pin",
                pinningRequired = false,
            ),
        )
    }

    @Test
    fun `uat and production require an active pin`() {
        assertThrows(IllegalArgumentException::class.java) {
            ReleaseCertificatePinning.resolve(
                "https://api.example.com",
                "",
                null,
                pinningRequired = true,
            )
        }
    }

    @Test
    fun `uat and production reject malformed backup pins`() {
        assertThrows(IllegalArgumentException::class.java) {
            ReleaseCertificatePinning.resolve(
                "https://api.example.com",
                activePin,
                "not-a-sha256-pin",
                pinningRequired = true,
            )
        }
    }

    @Test
    fun `rejects malformed configured pins`() {
        assertThrows(IllegalArgumentException::class.java) {
            ReleaseCertificatePinning.resolve(
                "https://api.example.com",
                "not-a-sha256-pin",
                backupPin,
            )
        }
    }

    @Test
    fun `rejects pinning configuration for a non-https url`() {
        assertThrows(IllegalArgumentException::class.java) {
            ReleaseCertificatePinning.resolve("http://api.example.com", activePin, null)
        }
    }

    private fun pin(bytes: ByteArray): String =
        "sha256/${Base64.getEncoder().encodeToString(bytes)}"
}
