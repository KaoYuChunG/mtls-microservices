package com.kao.authservice

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import org.springframework.http.MediaType
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

class PublicJwksProvider(signingKey: SigningKeyMaterial) {
    private val jwks = JWKSet(
        listOf(
            RSAKey.Builder(signingKey.publicKey)
                .keyID(signingKey.keyId)
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .build(),
        ),
    )

    fun document(): Map<String, Any> = jwks.toJSONObject()
}

@RestController
class JwksController(private val jwksProvider: PublicJwksProvider) {
    @GetMapping("/.well-known/jwks.json", produces = [MediaType.APPLICATION_JSON_VALUE])
    fun jwks(): Map<String, Any> = jwksProvider.document()
}
