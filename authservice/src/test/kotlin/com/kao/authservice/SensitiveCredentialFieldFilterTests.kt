package com.kao.authservice

import jakarta.servlet.FilterChain
import jakarta.servlet.ServletRequest
import jakarta.servlet.ServletResponse
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.mock.web.MockHttpServletResponse

class SensitiveCredentialFieldFilterTests {
    @Test
    fun `rejects certificate password headers without logging their values`() {
        val request = MockHttpServletRequest().apply {
            addHeader("X-PKCS12-Password", "sensitive-value")
        }
        val response = MockHttpServletResponse()
        val chain = RecordingFilterChain()

        SensitiveCredentialFieldFilter().doFilter(request, response, chain)

        assertEquals(400, response.status)
        assertFalse(chain.invoked)
        assertFalse(response.contentAsString.contains("sensitive-value"))
    }

    @Test
    fun `rejects certificate password query fields`() {
        val request = MockHttpServletRequest().apply {
            addParameter("clientP12Password", "sensitive-value")
        }
        val response = MockHttpServletResponse()
        val chain = RecordingFilterChain()

        SensitiveCredentialFieldFilter().doFilter(request, response, chain)

        assertEquals(400, response.status)
        assertFalse(chain.invoked)
    }

    @Test
    fun `does not reject the documented account login password field`() {
        val request = MockHttpServletRequest().apply {
            addParameter("password", "account-password")
        }
        val response = MockHttpServletResponse()
        val chain = RecordingFilterChain()

        SensitiveCredentialFieldFilter().doFilter(request, response, chain)

        assertEquals(200, response.status)
        assertTrue(chain.invoked)
    }

    private class RecordingFilterChain : FilterChain {
        var invoked = false

        override fun doFilter(request: ServletRequest, response: ServletResponse) {
            invoked = true
        }
    }
}
