package com.example.ordermtls.security

import org.junit.Assert.assertThrows
import org.junit.Test

class MtlsConfigurationTest {
    @Test
    fun `rejects plaintext backend`() {
        assertThrows(IllegalArgumentException::class.java) {
            MtlsConfiguration(
                baseUrl = "http://10.0.2.2:8080",
                caAsset = "private-ca.crt",
                clientP12Asset = "android-client.p12",
                clientP12Password = charArrayOf('t'),
            )
        }
    }

    @Test
    fun `rejects missing private ca asset name`() {
        assertThrows(IllegalArgumentException::class.java) {
            MtlsConfiguration(
                baseUrl = "https://10.0.2.2:8080",
                caAsset = "",
                clientP12Asset = "android-client.p12",
                clientP12Password = charArrayOf('t'),
            )
        }
    }

    @Test
    fun `allows a client-certificate-free configuration for negative handshake tests`() {
        MtlsConfiguration(
            baseUrl = "https://10.0.2.2:8445",
            caAsset = "private-ca.crt",
            clientP12Asset = null,
            clientP12Password = charArrayOf(),
        )
    }

    @Test
    fun `rejects a blank client certificate asset name`() {
        assertThrows(IllegalArgumentException::class.java) {
            MtlsConfiguration(
                baseUrl = "https://10.0.2.2:8445",
                caAsset = "private-ca.crt",
                clientP12Asset = "",
                clientP12Password = charArrayOf(),
            )
        }
    }

    @Test
    fun `rejects malformed backend url`() {
        assertThrows(IllegalArgumentException::class.java) {
            MtlsConfiguration(
                baseUrl = "not-a-url",
                clientP12Password = charArrayOf(),
            )
        }
    }
}
