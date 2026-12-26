package com.kao.authservice

import org.springframework.boot.context.properties.ConfigurationProperties

@ConfigurationProperties("auth")
class AuthProperties {
    var users: List<User> = emptyList()
    var jwt: Jwt = Jwt()

    class User {
        var id: String = ""
        var username: String = ""
        var password: String = ""
        var roles: List<String> = emptyList()
        var enabled: Boolean = true
    }

    class Jwt {
        var privateKeyPath: String = ""
        var keyId: String = ""
        var issuer: String = "authservice"
        var expirationSeconds: Long = 900
    }
}
