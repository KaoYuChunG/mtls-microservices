package com.kao.gateway.security

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.annotation.Profile
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import org.springframework.dao.DataAccessException
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey

@Component
@Profile("!test")
class InboundClientCertificateFilter(
    @Value("\${gateway.tls.inbound-client-san-uris}")
    configuredSanUris: String,
    private val revocationStore: RevocationStore,
) : OncePerRequestFilter() {
    private val allowedSanUris = configuredSanUris.split(';')
        .map(String::trim)
        .filter(String::isNotEmpty)
        .toSet()
        .also { require(it.isNotEmpty()) { "At least one inbound client SAN URI must be configured" } }

    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        val certificates = request.getAttribute("jakarta.servlet.request.X509Certificate") as? Array<*>
        val peerCertificate = certificates?.firstOrNull() as? X509Certificate
        val identity = peerCertificate?.let { certificate ->
            if (isAllowedClient(certificate)) CertificateIdentity.from(certificate) else null
        }
        if (identity == null) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN)
            return
        }
        val isRevoked = try {
            revocationStore.isCertificateRevoked(identity.fingerprintSha256, identity.serialNumber)
        } catch (_: DataAccessException) {
            response.sendError(HttpServletResponse.SC_SERVICE_UNAVAILABLE)
            return
        }
        if (isRevoked) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN)
            return
        }
        request.setAttribute(CLIENT_CERTIFICATE_IDENTITY_ATTRIBUTE, identity)
        filterChain.doFilter(request, response)
    }

    private fun isAllowedClient(certificate: X509Certificate?): Boolean {
        if (certificate == null) return false
        return try {
            certificate.checkValidity()
            val publicKey = certificate.publicKey as? RSAPublicKey ?: return false
            if (publicKey.modulus.bitLength() < MIN_RSA_BITS) return false
            if (CLIENT_AUTH_EKU !in certificate.extendedKeyUsage.orEmpty()) return false

            certificate.subjectAlternativeNames.orEmpty().any { name ->
                name.size >= 2 && name[0] == 6 &&
                    name[1] is String && name[1] in allowedSanUris
            }
        } catch (_: CertificateException) {
            false
        }
    }

    private companion object {
        const val CLIENT_CERTIFICATE_IDENTITY_ATTRIBUTE = "gateway.clientCertificateIdentity"
        const val MIN_RSA_BITS = 2048
        const val CLIENT_AUTH_EKU = "1.3.6.1.5.5.7.3.2"
    }
}
