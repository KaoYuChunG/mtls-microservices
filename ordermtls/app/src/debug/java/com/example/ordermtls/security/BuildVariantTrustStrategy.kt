package com.example.ordermtls.security

import android.content.Context
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion
import java.io.InputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

internal object BuildVariantTrustStrategy : NetworkTrustStrategy {
    override fun create(context: Context, configuration: MtlsConfiguration): OkHttpClient {
        val trustManager = privateCaTrustManager(
            context,
            requireNotNull(configuration.caAsset) { "Debug builds require a private-CA asset" },
        )
        val keyManagers = configuration.clientP12Asset?.let { asset ->
            clientKeyManagers(context, asset, configuration.clientP12Password)
        }
        val sslContext = SSLContext.getInstance("TLS").apply {
            init(keyManagers, arrayOf(trustManager), null)
        }

        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .connectionSpecs(tls13ConnectionSpecs())
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(15, TimeUnit.SECONDS)
            .build()
    }

    private fun privateCaTrustManager(
        context: Context,
        assetName: String,
    ): javax.net.ssl.X509TrustManager {
        val caKeyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("private-ca", loadCertificate(context.assets.open(assetName)))
        }
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(caKeyStore)
        val platformTrustManager = factory.trustManagers
            .filterIsInstance<javax.net.ssl.X509TrustManager>()
            .first()
        return ServerCertificatePolicyTrustManager(platformTrustManager)
    }

    private fun loadCertificate(input: InputStream): X509Certificate =
        input.use {
            CertificateFactory.getInstance("X.509").generateCertificate(it) as X509Certificate
        }

    private fun clientKeyManagers(
        context: Context,
        assetName: String,
        password: CharArray,
    ): Array<javax.net.ssl.KeyManager> {
        val keyStore = KeyStore.getInstance("PKCS12")
        context.assets.open(assetName).use { keyStore.load(it, password) }
        val factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        factory.init(keyStore, password)
        return factory.keyManagers
    }
}

private fun tls13ConnectionSpecs(): List<ConnectionSpec> =
    listOf(
        ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3)
            .build(),
    )
