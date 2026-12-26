package com.example.ordermtls.presentation

import android.content.Context
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.ordermtls.data.remote.ApiFactory
import com.example.ordermtls.data.repository.AuthFailure
import com.example.ordermtls.data.repository.AuthRepository
import com.example.ordermtls.data.repository.AuthRepositoryException
import com.example.ordermtls.security.AuthenticatedIdentity
import com.example.ordermtls.security.JwtVerifier
import com.example.ordermtls.security.MtlsConfiguration
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

sealed interface AuthUiState {
    data object Idle : AuthUiState
    data object Loading : AuthUiState
    data class Authenticated(val identity: AuthenticatedIdentity) : AuthUiState
    data class Protected(val identity: AuthenticatedIdentity, val response: String) : AuthUiState
    data class ProtectedError(val identity: AuthenticatedIdentity, val message: String) : AuthUiState
    data class Error(val message: String) : AuthUiState
    data object Unauthenticated : AuthUiState

    val hasActiveSession: Boolean
        get() = this is Authenticated || this is Protected || this is ProtectedError
}

class AuthViewModel(private val context: Context) : ViewModel() {
    private val _state = MutableStateFlow<AuthUiState>(AuthUiState.Idle)
    val state: StateFlow<AuthUiState> = _state.asStateFlow()
    private var repository: AuthRepository? = null
    private var authenticatedIdentity: AuthenticatedIdentity? = null

    fun login(
        baseUrl: String,
        username: String,
        password: String,
        caAsset: String?,
        clientP12Asset: String?,
        clientP12Password: CharArray,
        activeSpkiPin: String?,
        backupSpkiPin: String?,
        pinningRequired: Boolean,
        issuer: String = "authservice",
    ) {
        repository?.logout()
        repository = null
        authenticatedIdentity = null
        _state.value = AuthUiState.Loading
        viewModelScope.launch {
            val repository = try {
                val configuration = MtlsConfiguration(
                    baseUrl = baseUrl,
                    activeSpkiPin = activeSpkiPin,
                    backupSpkiPin = backupSpkiPin,
                    pinningRequired = pinningRequired,
                    caAsset = caAsset,
                    clientP12Asset = clientP12Asset,
                    clientP12Password = clientP12Password,
                )
                val api = ApiFactory.create(context, configuration)
                AuthRepository(api, JwtVerifier(issuer)).also { this@AuthViewModel.repository = it }
            } catch (exception: Exception) {
                _state.value = AuthUiState.Error(
                    if (exception is java.security.KeyStoreException || exception is java.io.FileNotFoundException) {
                        "Client certificate or private-CA asset is missing or invalid"
                    } else {
                        "mTLS configuration failed"
                    },
                )
                return@launch
            } finally {
                clientP12Password.fill('\u0000')
            }
            val result = repository.login(username, password)
            _state.value = result.fold(
                onSuccess = {
                    authenticatedIdentity = it
                    AuthUiState.Authenticated(it)
                },
                onFailure = { failure ->
                    val authFailure = (failure as? AuthRepositoryException)?.failure
                    AuthUiState.Error(errorMessage(authFailure, failure.message))
                },
            )
        }
    }

    fun protectedRequest() {
        val identity = authenticatedIdentity
        val repository = repository
        if (identity == null || repository == null) {
            _state.value = AuthUiState.Error("Login first")
            return
        }

        _state.value = AuthUiState.Loading
        viewModelScope.launch {
            val result = repository.protectedRequest()
            _state.value = result.fold(
                onSuccess = { AuthUiState.Protected(identity, it) },
                onFailure = { failure ->
                    val authFailure = (failure as? AuthRepositoryException)?.failure
                    if (authFailure == AuthFailure.InvalidCredentials) {
                        authenticatedIdentity = null
                        AuthUiState.Unauthenticated
                    } else {
                        AuthUiState.ProtectedError(identity, errorMessage(authFailure, failure.message))
                    }
                },
            )
        }
    }

    fun logout() {
        repository?.logout()
        repository = null
        authenticatedIdentity = null
        _state.value = AuthUiState.Unauthenticated
    }

    private fun errorMessage(failure: AuthFailure?, fallback: String?): String =
        when (failure) {
            AuthFailure.InvalidCredentials -> "Invalid username or password"
            AuthFailure.Validation -> "Username and password are required"
            is AuthFailure.Tls -> "TLS certificate or handshake failure"
            is AuthFailure.Network -> fallback ?: "Network request failed"
            is AuthFailure.Token -> "The server returned an invalid token"
            is AuthFailure.Forbidden -> "Insufficient permissions"
            null -> fallback ?: "Request failed"
        }
}
