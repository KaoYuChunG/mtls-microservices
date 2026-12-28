package com.example.ordermtls.presentation

import com.example.ordermtls.security.AuthenticatedIdentity
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthUiStateTest {
    private val identity = AuthenticatedIdentity("user-1", listOf("USER"))

    @Test
    fun `authenticated and protected states retain an active session`() {
        assertTrue(AuthUiState.Authenticated(identity).hasActiveSession)
        assertTrue(AuthUiState.Protected(identity, "authorized").hasActiveSession)
        assertTrue(AuthUiState.ProtectedError(identity, "Insufficient permissions").hasActiveSession)
    }

    @Test
    fun `unauthenticated and login error states do not retain a session`() {
        assertFalse(AuthUiState.Unauthenticated.hasActiveSession)
        assertFalse(AuthUiState.Error("Invalid username or password").hasActiveSession)
    }
}
