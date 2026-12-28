package com.kao.authservice

import tools.jackson.databind.JsonNode
import jakarta.servlet.http.HttpServletRequest

object SensitiveCredentialFields {
    fun isSensitiveFieldName(name: String): Boolean {
        val normalized = name.filter(Char::isLetterOrDigit).lowercase()
        val identifiesCertificate = listOf("p12", "pkcs12", "certificate", "cert", "keystore", "privatekey")
            .any(normalized::contains)
        val identifiesPassword = listOf("password", "passwd", "passphrase", "passcode", "pass")
            .any(normalized::contains)
        return identifiesCertificate && identifiesPassword
    }

    fun requestContainsSensitiveName(request: HttpServletRequest): Boolean =
        request.headerNames?.toList().orEmpty().any(::isSensitiveFieldName) ||
            request.parameterMap.keys.any(::isSensitiveFieldName)

    fun jsonContainsSensitiveName(node: JsonNode): Boolean =
        when {
            node.isObject -> node.properties().asSequence().any { (name, value) ->
                isSensitiveFieldName(name) || jsonContainsSensitiveName(value)
            }
            node.isArray -> node.iterator().asSequence().any(::jsonContainsSensitiveName)
            else -> false
        }
}
