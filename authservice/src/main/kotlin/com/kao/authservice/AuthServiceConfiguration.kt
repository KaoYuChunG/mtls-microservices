package com.kao.authservice

import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.crypto.password.PasswordEncoder

@Configuration
@EnableConfigurationProperties(AuthProperties::class)
class AuthServiceConfiguration {
    @Bean
    fun passwordEncoder(): PasswordEncoder = BCryptPasswordEncoder()

    @Bean
    fun inMemoryUserStore(
        properties: AuthProperties,
        passwordEncoder: PasswordEncoder,
    ): InMemoryUserStore = InMemoryUserStore(properties.users, passwordEncoder)

    @Bean
    fun signingKeyMaterial(properties: AuthProperties): SigningKeyMaterial =
        SigningKeyMaterial.load(properties.jwt.privateKeyPath, properties.jwt.keyId)

    @Bean
    fun jwtTokenIssuer(
        signingKeyMaterial: SigningKeyMaterial,
        properties: AuthProperties,
        revocationStore: RevocationStore,
    ): JwtTokenIssuer = JwtTokenIssuer(signingKeyMaterial, properties.jwt, revocationStore)

    @Bean
    fun publicJwksProvider(signingKeyMaterial: SigningKeyMaterial): PublicJwksProvider =
        PublicJwksProvider(signingKeyMaterial)
}
