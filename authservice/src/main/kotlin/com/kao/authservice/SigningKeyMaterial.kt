package com.kao.authservice

import java.io.File
import java.security.KeyFactory
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPublicKeySpec
import java.util.Base64

data class SigningKeyMaterial(
    val privateKey: RSAPrivateKey,
    val publicKey: RSAPublicKey,
    val keyId: String,
) {
    companion object {
        fun load(privateKeyPath: String, keyId: String): SigningKeyMaterial {
            require(privateKeyPath.isNotBlank()) { "Configure auth.jwt.private-key-path" }
            require(keyId.isNotBlank()) { "Configure auth.jwt.key-id" }

            val pem = File(privateKeyPath).readText()
            require(pem.contains("-----BEGIN PRIVATE KEY-----") && pem.contains("-----END PRIVATE KEY-----")) {
                "Signing key must be an unencrypted PKCS#8 PEM private key"
            }

            val encoded = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .filterNot(Char::isWhitespace)
            val keyBytes = try {
                Base64.getDecoder().decode(encoded)
            } catch (exception: IllegalArgumentException) {
                throw IllegalStateException("Signing key file is not valid base64-encoded PKCS#8 PEM", exception)
            }

            val privateKey = KeyFactory.getInstance("RSA")
                .generatePrivate(PKCS8EncodedKeySpec(keyBytes)) as? RSAPrivateCrtKey
                ?: throw IllegalStateException("Signing key must be an RSA CRT private key")
            val publicKey = KeyFactory.getInstance("RSA")
                .generatePublic(RSAPublicKeySpec(privateKey.modulus, privateKey.publicExponent)) as RSAPublicKey

            return SigningKeyMaterial(privateKey, publicKey, keyId)
        }
    }
}
