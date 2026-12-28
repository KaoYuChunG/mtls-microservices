package com.example.ordermtls.data.repository

import com.example.ordermtls.data.remote.AuthApi
import com.example.ordermtls.data.remote.Jwk
import com.example.ordermtls.data.remote.LoginRequest
import com.example.ordermtls.security.AuthenticatedIdentity
import com.example.ordermtls.security.JwtVerifier

sealed interface AuthFailure {
    data object InvalidCredentials : AuthFailure
    data object Validation : AuthFailure
    data class Tls(val message: String) : AuthFailure
    data class Network(val message: String) : AuthFailure
    data class Token(val message: String) : AuthFailure
    data class Forbidden(val message: String) : AuthFailure
}

class AuthRepository(
    private val api: AuthApi,
    private val jwtVerifier: JwtVerifier,
) {
    private var accessToken: String? = null
    private var identity: AuthenticatedIdentity? = null

    suspend fun login(username: String, password: String): Result<AuthenticatedIdentity> {
        if (username.isBlank() || password.isBlank()) {
            return Result.failure(AuthRepositoryException(AuthFailure.Validation))
        }

        return try {
            val loginResponse = api.login(LoginRequest(username, password))
            if (loginResponse.code() == 401) {
                return Result.failure(AuthRepositoryException(AuthFailure.InvalidCredentials))
            }
            if (loginResponse.code() == 400) {
                return Result.failure(AuthRepositoryException(AuthFailure.Validation))
            }
            if (!loginResponse.isSuccessful) {
                return Result.failure(AuthRepositoryException(AuthFailure.Network("Login failed with HTTP ${loginResponse.code()}")))
            }

            val body = loginResponse.body()
                ?: return Result.failure(AuthRepositoryException(AuthFailure.Token("Login response has no body")))
            if (body.tokenType != "Bearer" || body.accessToken.isBlank()) {
                return Result.failure(AuthRepositoryException(AuthFailure.Token("Invalid bearer response")))
            }

            val jwksResponse = api.jwks()
            if (!jwksResponse.isSuccessful) {
                return Result.failure(AuthRepositoryException(AuthFailure.Network("JWKS failed with HTTP ${jwksResponse.code()}")))
            }
            val keyId = com.auth0.jwt.JWT.decode(body.accessToken).keyId
                ?: return Result.failure(AuthRepositoryException(AuthFailure.Token("JWT kid is missing")))
            val jwk = findJwk(jwksResponse.body()?.keys.orEmpty(), keyId)
                ?: return Result.failure(AuthRepositoryException(AuthFailure.Token("No matching JWKS key")))

            val authenticated = jwtVerifier.verify(body.accessToken, jwk)
            accessToken = body.accessToken
            identity = authenticated
            Result.success(authenticated)
        } catch (exception: javax.net.ssl.SSLException) {
            Result.failure(AuthRepositoryException(AuthFailure.Tls(exception.message ?: "TLS handshake failed")))
        } catch (exception: java.security.cert.CertificateException) {
            Result.failure(AuthRepositoryException(AuthFailure.Tls(exception.message ?: "Certificate validation failed")))
        } catch (exception: IllegalArgumentException) {
            Result.failure(AuthRepositoryException(AuthFailure.Token(exception.message ?: "Invalid JWT")))
        } catch (exception: Exception) {
            Result.failure(AuthRepositoryException(AuthFailure.Network(exception.message ?: "Network request failed")))
        }
    }

    suspend fun protectedRequest(): Result<String> {
        val token = accessToken
            ?: return Result.failure(AuthRepositoryException(AuthFailure.InvalidCredentials))
        return try {
            val response = api.protected("Bearer $token")
            if (response.code() == 401) {
                accessToken = null
                identity = null
                return Result.failure(AuthRepositoryException(AuthFailure.InvalidCredentials))
            }
            if (response.code() == 403) {
                return Result.failure(AuthRepositoryException(AuthFailure.Forbidden("Insufficient permissions")))
            }
            if (!response.isSuccessful) {
                return Result.failure(AuthRepositoryException(AuthFailure.Network("Protected request failed with HTTP ${response.code()}")))
            }
            Result.success(response.body()?.status.orEmpty())
        } catch (exception: javax.net.ssl.SSLException) {
            Result.failure(AuthRepositoryException(AuthFailure.Tls(exception.message ?: "TLS handshake failed")))
        } catch (exception: Exception) {
            Result.failure(AuthRepositoryException(AuthFailure.Network(exception.message ?: "Network request failed")))
        }
    }

    fun logout() {
        accessToken = null
        identity = null
    }

    private fun findJwk(keys: List<Jwk>, keyId: String): Jwk? =
        keys.firstOrNull { it.kid == keyId && it.kty == "RSA" }
}

class AuthRepositoryException(val failure: AuthFailure) : Exception(
    when (failure) {
        AuthFailure.InvalidCredentials -> "Invalid credentials"
        AuthFailure.Validation -> "Validation failed"
        is AuthFailure.Tls -> failure.message
        is AuthFailure.Network -> failure.message
        is AuthFailure.Token -> failure.message
        is AuthFailure.Forbidden -> failure.message
    },
)
