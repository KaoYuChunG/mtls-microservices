package com.example.ordermtls.data.remote

import com.google.gson.annotations.SerializedName
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST

data class LoginRequest(
    val username: String,
    val password: String,
)

data class LoginResponse(
    @SerializedName("access_token") val accessToken: String,
    @SerializedName("token_type") val tokenType: String,
    @SerializedName("expires_in") val expiresIn: Long,
)

data class JwksResponse(val keys: List<Jwk>)

data class Jwk(
    val kty: String,
    val kid: String,
    val use: String?,
    val alg: String?,
    val n: String,
    val e: String,
)

data class ProtectedResponse(
    val status: String = "",
)

interface AuthApi {
    @POST("/api/auth/login")
    suspend fun login(@Body request: LoginRequest): Response<LoginResponse>

    @GET("/.well-known/jwks.json")
    suspend fun jwks(): Response<JwksResponse>

    @GET("/api/orders/protected")
    suspend fun protected(
        @Header("Authorization") authorization: String,
    ): Response<ProtectedResponse>
}
