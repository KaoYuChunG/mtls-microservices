package com.kao.orderservice

import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RestController

data class ProtectedOrderResponse(
    val status: String,
    val userId: String,
    val roles: List<String>,
)

@RestController
class OrderController {
    @GetMapping("/api/orders/protected")
    fun protectedOrder(
        @RequestHeader("X-User-Id", required = false) userId: String?,
        @RequestHeader("X-User-Roles", required = false) rolesHeader: String?,
    ): ResponseEntity<ProtectedOrderResponse> {
        if (userId.isNullOrBlank() || rolesHeader.isNullOrBlank()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
        }

        val roles = rolesHeader.split(",").map(String::trim).filter(String::isNotBlank)
        if (roles.isEmpty()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build()
        }
        if ("ADMIN" !in roles) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build()
        }

        return ResponseEntity.ok(ProtectedOrderResponse("authorized", userId, roles))
    }
}
