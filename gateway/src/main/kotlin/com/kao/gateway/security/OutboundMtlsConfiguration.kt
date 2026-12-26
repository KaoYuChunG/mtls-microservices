package com.kao.gateway.security

import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Profile
import org.springframework.http.client.JdkClientHttpRequestFactory
import org.springframework.web.client.RestClient
import java.net.http.HttpClient
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

@Configuration
class OutboundMtlsConfiguration {
    @Bean
    @Profile("!test")
    @Qualifier("authRestClient")
    fun authRestClient(
        @Value("\${gateway.auth.base-url}") baseUrl: String,
        sslContext: SSLContext,
    ): RestClient = createRestClient(baseUrl, sslContext)

    @Bean
    @Profile("!test")
    @Qualifier("orderRestClient")
    fun orderRestClient(
        @Value("\${gateway.order.base-url}") baseUrl: String,
        sslContext: SSLContext,
    ): RestClient = createRestClient(baseUrl, sslContext)

    @Bean
    @Profile("!test")
    fun outboundSslContext(
        @Value("\${gateway.outbound.key-store}") keyStorePath: String,
        @Value("\${gateway.outbound.key-store-password}") keyStorePassword: String,
        @Value("\${gateway.outbound.trust-store}") trustStorePath: String,
        @Value("\${gateway.outbound.trust-store-password}") trustStorePassword: String,
    ): SSLContext {
        val keyStore = loadStore(keyStorePath, keyStorePassword)
        val trustStore = loadStore(trustStorePath, trustStorePassword)

        val keyManagerFactory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        keyManagerFactory.init(keyStore, keyStorePassword.toCharArray())
        val trustManagerFactory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        trustManagerFactory.init(trustStore)
        val trustManager = trustManagerFactory.trustManagers
            .filterIsInstance<X509TrustManager>()
            .firstOrNull()
            ?: error("Outbound trust store did not create an X509 trust manager")

        return SSLContext.getInstance("TLS").apply {
            init(keyManagerFactory.keyManagers, arrayOf(ServerCertificatePolicyTrustManager(trustManager)), null)
        }
    }

    @Bean
    @Profile("test")
    @Qualifier("authRestClient")
    fun testAuthRestClient(): RestClient = RestClient.create()

    @Bean
    @Profile("test")
    @Qualifier("orderRestClient")
    fun testOrderRestClient(): RestClient = RestClient.create()

    @Bean
    @Profile("test")
    fun testSslContext(): SSLContext = SSLContext.getDefault()

    private fun loadStore(path: String, password: String): KeyStore =
        KeyStore.getInstance("PKCS12").apply {
            Files.newInputStream(Path.of(path)).use { load(it, password.toCharArray()) }
        }

    private fun createRestClient(baseUrl: String, sslContext: SSLContext): RestClient {
        require(baseUrl.startsWith("https://")) { "Upstream services must use HTTPS" }
        val httpClient = HttpClient.newBuilder()
            .sslContext(sslContext)
            .sslParameters(SSLParameters().apply {
                protocols = arrayOf("TLSv1.3")
                endpointIdentificationAlgorithm = "HTTPS"
            })
            .connectTimeout(java.time.Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build()
        return RestClient.builder()
            .baseUrl(baseUrl)
            .requestFactory(JdkClientHttpRequestFactory(httpClient).apply {
                setReadTimeout(java.time.Duration.ofSeconds(15))
            })
            .build()
    }
}
