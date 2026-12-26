package com.example.ordermtls.security

import android.content.Context
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.util.Base64

data class MtlsConfiguration(
    val baseUrl: String,
    val clientP12Password: CharArray,
    val caAsset: String? = null,
    val clientP12Asset: String? = null,
    val activeSpkiPin: String? = null,
    val backupSpkiPin: String? = null,
    val pinningRequired: Boolean = false,
) {
    init {
        val backendUrl = baseUrl.toHttpUrlOrNull()
        require(backendUrl != null && backendUrl.isHttps) { "mTLS endpoints must use HTTPS" }
        require(caAsset == null || caAsset.isNotBlank()) { "Private-CA asset cannot be blank" }
        require(clientP12Asset == null || clientP12Asset.isNotBlank()) {
            "Client PKCS12 asset cannot be blank"
        }
    }
}

internal interface NetworkTrustStrategy {
    fun create(context: Context, configuration: MtlsConfiguration): OkHttpClient
}

object MtlsClient {
    fun create(context: Context, configuration: MtlsConfiguration): OkHttpClient =
        BuildVariantTrustStrategy.create(context, configuration)
}

internal data class ResolvedCertificatePins(
    val host: String,
    val values: List<String>,
    val certificatePinner: CertificatePinner,
)

internal object ReleaseCertificatePinning {
    fun resolve(
        baseUrl: String,
        activePin: String?,
        backupPin: String?,
        pinningRequired: Boolean = false,
    ): ResolvedCertificatePins? {
        val backendUrl = baseUrl.toHttpUrlOrNull()
            ?: throw IllegalArgumentException("Release backend URL is invalid")
        require(backendUrl.isHttps) { "Release backend URL must use HTTPS" }

        val active = activePin?.trim().orEmpty()
        val backup = backupPin?.trim().orEmpty()

        if (active.isEmpty()) {
            require(!pinningRequired) {
                "Release pinning requires a non-empty active SPKI pin"
            }
            return null
        }

        validateSpkiPin(active)
        if (backup.isNotEmpty()) validateSpkiPin(backup)

        val pins = listOf(active, backup)
            .filter(String::isNotEmpty)
            .distinct()
        val builder = CertificatePinner.Builder()
        builder.add(backendUrl.host, *pins.toTypedArray())
        return ResolvedCertificatePins(backendUrl.host, pins, builder.build())
    }
}

private fun validateSpkiPin(pin: String) {
    require(pin.startsWith("sha256/")) { "SPKI pin must use sha256/<base64> format" }
    val encoded = pin.removePrefix("sha256/")
    val decoded = try {
        Base64.getDecoder().decode(encoded)
    } catch (_: IllegalArgumentException) {
        throw IllegalArgumentException("SPKI pin must contain valid Base64 data")
    }
    require(decoded.size == 32) { "SHA-256 SPKI pin must decode to 32 bytes" }
}
