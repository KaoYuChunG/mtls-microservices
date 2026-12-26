package com.kao.gateway.security

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter

@Component
class SensitiveCredentialFieldFilter : OncePerRequestFilter() {
    override fun doFilterInternal(
        request: HttpServletRequest,
        response: HttpServletResponse,
        filterChain: FilterChain,
    ) {
        if (SensitiveCredentialFields.requestContainsSensitiveName(request)) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST)
            return
        }
        filterChain.doFilter(request, response)
    }
}
