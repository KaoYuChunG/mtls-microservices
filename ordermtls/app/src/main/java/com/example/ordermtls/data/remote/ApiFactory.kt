package com.example.ordermtls.data.remote

import android.content.Context
import com.example.ordermtls.security.MtlsClient
import com.example.ordermtls.security.MtlsConfiguration
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory

object ApiFactory {
    fun create(context: Context, configuration: MtlsConfiguration): AuthApi {
        val retrofit = Retrofit.Builder()
            .baseUrl(normalizeBaseUrl(configuration.baseUrl))
            .client(MtlsClient.create(context, configuration))
            .addConverterFactory(GsonConverterFactory.create())
            .build()
        return retrofit.create(AuthApi::class.java)
    }

    private fun normalizeBaseUrl(baseUrl: String): String =
        if (baseUrl.endsWith("/")) baseUrl else "$baseUrl/"
}
