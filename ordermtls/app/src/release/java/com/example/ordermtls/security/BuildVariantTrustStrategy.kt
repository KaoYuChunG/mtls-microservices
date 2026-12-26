package com.example.ordermtls.security

import android.content.Context
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

internal object BuildVariantTrustStrategy : NetworkTrustStrategy {
    override fun create(context: Context, configuration: MtlsConfiguration): OkHttpClient {
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        val trustManager = factory.trustManagers
            .filterIsInstance<javax.net.ssl.X509TrustManager>()
            .first()
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), null)
        }
        // TODO: Configure the production domain and Cloudflare SPKI pins before release.
        val pinner = ReleaseCertificatePinning.resolve(
            configuration.baseUrl,
            configuration.activeSpkiPin,
            configuration.backupSpkiPin,
            pinningRequired = configuration.pinningRequired,
        )?.certificatePinner

        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .connectionSpecs(
                listOf(
                    ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
                        .tlsVersions(TlsVersion.TLS_1_3)
                        .build(),
                ),
            )
            .apply { if (pinner != null) certificatePinner(pinner) }
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .build()
    }
}
