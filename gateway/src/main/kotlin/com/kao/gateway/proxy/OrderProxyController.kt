package com.kao.gateway.proxy

import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.http.HttpHeaders
import org.springframework.http.HttpStatus
import org.springframework.http.MediaType
import org.springframework.http.ResponseEntity
import org.springframework.security.core.annotation.AuthenticationPrincipal
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController
import org.springframework.web.client.RestClient
import org.springframework.web.client.RestClientException
import org.slf4j.LoggerFactory

@RestController
class OrderProxyController(
    @Qualifier("orderRestClient") private val orderRestClient: RestClient,
) {
    private val logger = LoggerFactory.getLogger(OrderProxyController::class.java)

    @GetMapping("/api/orders/protected")
    fun protectedOrder(@AuthenticationPrincipal jwt: Jwt): ResponseEntity<String> =
        try {
            val userId = jwt.subject?.takeIf { it.isNotBlank() }
                ?: return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
            val rolesList = jwt.getClaimAsStringList("roles")
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?.distinct()
                .orEmpty()
            if (rolesList.isEmpty()) {
                ResponseEntity.status(HttpStatus.FORBIDDEN).build()
            } else {
                val roles = rolesList.joinToString(",")
                orderRestClient.get()
                    .uri("/api/orders/protected")
                    .header("X-User-Id", userId)
                    .header("X-User-Roles", roles)
                    .accept(MediaType.APPLICATION_JSON)
                    .exchange { _, response ->
                        val body = response.body.bufferedReader(Charsets.UTF_8).use { it.readText() }
                        val contentType = response.headers.contentType ?: MediaType.APPLICATION_JSON
                        ResponseEntity.status(response.statusCode)
                            .header(HttpHeaders.CONTENT_TYPE, contentType.toString())
                            .body(body)
                    }
            }
        } catch (exception: RestClientException) {
            logger.warn("Order Service proxy request failed ({})", exception.javaClass.simpleName)
            ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).build()
        }
}
