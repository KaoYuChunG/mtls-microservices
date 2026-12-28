package com.kao.gateway.proxy

import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.http.HttpHeaders
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import jakarta.servlet.http.HttpServletRequest
import com.kao.gateway.security.CertificateIdentity
import com.kao.gateway.security.SensitiveCredentialFields
import tools.jackson.databind.ObjectMapper
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import org.slf4j.LoggerFactory

@RestController
class AuthProxyController(
    @Qualifier("authRestClient") private val authRestClient: RestClient,
    private val objectMapper: ObjectMapper,
) {
    private val logger = LoggerFactory.getLogger(AuthProxyController::class.java)

    @PostMapping("/api/auth/login", consumes = [MediaType.APPLICATION_JSON_VALUE])
    fun login(
        @RequestBody requestBody: String,
        request: HttpServletRequest,
    ): ResponseEntity<String> {
        if (SensitiveCredentialFields.requestContainsSensitiveName(request) ||
            SensitiveCredentialFields.jsonBodyContainsSensitiveName(requestBody, objectMapper)
        ) {
            return ResponseEntity.badRequest().build()
        }
        val identity = request.getAttribute("gateway.clientCertificateIdentity") as? CertificateIdentity
            ?: return ResponseEntity.status(403).build()
        return try {
            authRestClient.post()
                .uri("/api/auth/login")
                .header("X-Client-Cert-SHA256", identity.fingerprintSha256)
                .header("X-Client-Cert-Serial", identity.serialNumber)
                .contentType(MediaType.APPLICATION_JSON)
                .body(requestBody)
                .exchange { _, response -> copyResponse(response) }
        } catch (exception: RestClientException) {
            logger.warn("Auth Service login proxy request failed ({})", exception.javaClass.simpleName)
            ResponseEntity.status(503).build()
        }
    }

    @GetMapping("/.well-known/jwks.json")
    fun jwks(): ResponseEntity<String> =
        try {
            authRestClient.get()
                .uri("/.well-known/jwks.json")
                .accept(MediaType.APPLICATION_JSON)
                .exchange { _, response -> copyResponse(response) }
        } catch (exception: RestClientException) {
            logger.warn("Auth Service JWKS proxy request failed ({})", exception.javaClass.simpleName)
            ResponseEntity.status(503).build()
        }

    private fun copyResponse(response: org.springframework.http.client.ClientHttpResponse): ResponseEntity<String> {
        val body = response.body.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val contentType = response.headers.contentType ?: MediaType.APPLICATION_JSON
        return ResponseEntity.status(response.statusCode)
            .header(HttpHeaders.CONTENT_TYPE, contentType.toString())
            .body(body)
    }
}
