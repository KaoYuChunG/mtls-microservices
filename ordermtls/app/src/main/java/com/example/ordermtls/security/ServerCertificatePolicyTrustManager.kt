package com.example.ordermtls.security

import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import javax.net.ssl.X509TrustManager

class ServerCertificatePolicyTrustManager(
    private val delegate: X509TrustManager,
) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) {
        delegate.checkClientTrusted(chain, authType)
    }

    override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
        val leaf = chain.firstOrNull() ?: throw CertificateException("Server certificate chain is empty")
        leaf.checkValidity()
        val publicKey = leaf.publicKey as? RSAPublicKey
            ?: throw CertificateException("Server certificate must use RSA")
        if (publicKey.modulus.bitLength() < MIN_RSA_BITS) {
            throw CertificateException("Server RSA key is below the minimum size")
        }
        if (SERVER_AUTH_EKU !in leaf.extendedKeyUsage.orEmpty()) {
            throw CertificateException("Server certificate is missing serverAuth EKU")
        }
        delegate.checkServerTrusted(chain, authType)
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers

    private companion object {
        const val MIN_RSA_BITS = 2048
        const val SERVER_AUTH_EKU = "1.3.6.1.5.5.7.3.1"
    }
}
