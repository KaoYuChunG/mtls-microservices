package com.kao.authservice

import com.fasterxml.jackson.annotation.JsonAnySetter
import tools.jackson.databind.JsonNode
import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import jakarta.servlet.http.HttpServletRequest
import java.util.UUID

data class LoginRequest(
    val username: String? = null,
    val password: String? = null,
) {
    val additionalFields: MutableMap<String, JsonNode> = mutableMapOf()

    @JsonAnySetter
    fun captureAdditionalField(name: String, value: JsonNode) {
        additionalFields[name] = value
    }
}

data class LoginResponse(
    val access_token: String,
    val token_type: String = "Bearer",
    val expires_in: Long,
)

@RestController
class AuthController(
    private val userStore: InMemoryUserStore,
    private val tokenIssuer: JwtTokenIssuer,
    private val revocationStore: RevocationStore,
) {
    @PostMapping("/api/auth/login")
    fun login(
        @RequestBody request: LoginRequest,
        servletRequest: HttpServletRequest,
    ): ResponseEntity<LoginResponse> {
        if (SensitiveCredentialFields.requestContainsSensitiveName(servletRequest) ||
            request.additionalFields.any { (name, value) ->
                SensitiveCredentialFields.isSensitiveFieldName(name) ||
                    SensitiveCredentialFields.jsonContainsSensitiveName(value)
            }
        ) {
            return ResponseEntity.badRequest().build()
        }
        val fingerprint = servletRequest.getHeader("X-Client-Cert-SHA256")
            ?.lowercase()
            ?.takeIf { it.matches(Regex("[0-9a-f]{64}")) }
            ?: return ResponseEntity.status(HttpStatus.FORBIDDEN).build()
        val serialNumber = servletRequest.getHeader("X-Client-Cert-Serial")
            ?.lowercase()
            ?.takeIf { it.matches(Regex("[0-9a-f]+")) }
            ?: return ResponseEntity.status(HttpStatus.FORBIDDEN).build()
        val clientCertificateRevoked = try {
            revocationStore.isCertificateRevoked(fingerprint, serialNumber)
        } catch (_: org.springframework.dao.DataAccessException) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build()
        }
        if (clientCertificateRevoked) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build()
        }
        val username = request.username?.takeIf(String::isNotBlank)
            ?: return ResponseEntity.badRequest().build()
        val password = request.password?.takeIf(String::isNotBlank)
            ?: return ResponseEntity.badRequest().build()
        val user = userStore.authenticate(username, password)
            ?: return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
        val token = tokenIssuer.issue(
            user,
            CertificateIdentity(fingerprint, serialNumber),
            UUID.randomUUID().toString(),
        )

        return ResponseEntity.ok(LoginResponse(token.value, expires_in = token.expiresIn))
    }
}
