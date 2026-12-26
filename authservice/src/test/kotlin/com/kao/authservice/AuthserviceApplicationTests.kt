package com.kao.authservice

import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jwt.SignedJWT
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired

import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import java.nio.file.Files
import java.nio.file.Path
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.util.Base64

@SpringBootTest(classes = [AuthserviceApplication::class])
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthserviceApplicationTests(
    @Autowired private val mockMvc: MockMvc,
) {

    @Test
    fun `successful login returns signed token with expected claims`() {
        val response = mockMvc.perform(login("admin", "test-password"))
            .andExpect(status().isOk)
            .andReturn()
            .response
        assertTrue(response.contentAsString.contains("\"token_type\":\"Bearer\""))
        assertTrue(response.contentAsString.contains("\"expires_in\":900"))
        val accessToken = Regex("\"access_token\":\"([^\"]+)\"")
            .find(response.contentAsString)?.groupValues?.get(1)
            ?: error("Successful login did not return an access token")
        val jwt = SignedJWT.parse(accessToken)
        assertEquals("test-key", jwt.header.keyID)
        assertTrue(jwt.verify(RSASSAVerifier(rsaKeyPair.public as java.security.interfaces.RSAPublicKey)))
        assertEquals("user-1", jwt.jwtClaimsSet.subject)
        assertTrue(jwt.jwtClaimsSet.jwtid.isNotBlank())
        assertEquals("a".repeat(64), jwt.jwtClaimsSet.getStringClaim("client_cert_sha256"))
        assertEquals("01", jwt.jwtClaimsSet.getStringClaim("client_cert_serial"))
        assertEquals(listOf("ADMIN", "USER"), jwt.jwtClaimsSet.getStringListClaim("roles"))
        assertNotNull(jwt.jwtClaimsSet.expirationTime)
        assertTrue(jwt.jwtClaimsSet.expirationTime.after(java.util.Date()))
    }

    @Test
    fun `invalid credentials return unauthorized without a response body`() {
        val response = mockMvc.perform(login("admin", "incorrect"))
            .andExpect(status().isUnauthorized)
            .andReturn()

        assertTrue(response.response.contentAsString.isEmpty())
    }

    @Test
    fun `missing login fields return bad request`() {
        mockMvc.perform(
            post("/api/auth/login")
                .contentType("application/json")
                .header("X-Client-Cert-SHA256", "a".repeat(64))
                .header("X-Client-Cert-Serial", "01")
                .content("{}"),
        )
            .andExpect(status().isBadRequest)
    }

    @Test
    fun `login rejects a PKCS12 password field without reflecting its value`() {
        val sensitiveValue = "local-p12-secret"
        val response = mockMvc.perform(
            post("/api/auth/login")
                .contentType("application/json")
                .header("X-Client-Cert-SHA256", "a".repeat(64))
                .header("X-Client-Cert-Serial", "01")
                .content(
                    """{"username":"admin","password":"test-password","client":{"pkcs12Password":"$sensitiveValue"}}""",
                ),
        )
            .andExpect(status().isBadRequest)
            .andReturn()
            .response

        assertFalse(response.contentAsString.contains(sensitiveValue))
    }

    @Test
    fun `JWKS exposes the matching public key and no private parameters`() {
        val response = mockMvc.perform(get("/.well-known/jwks.json"))
            .andExpect(status().isOk)
            .andReturn()
            .response
        val key = JWKSet.parse(response.contentAsString).keys.single() as RSAKey
        assertEquals("test-key", key.keyID)
        assertEquals(KeyUse.SIGNATURE, key.keyUse)
        assertEquals(JWSAlgorithm.RS256, key.algorithm)
        assertTrue(key.modulus.toString().isNotBlank())
        assertTrue(key.publicExponent.toString().isNotBlank())
        listOf("d", "p", "q", "dp", "dq", "qi", "oth").forEach { privateParameter ->
            assertFalse(key.toJSONObject().containsKey(privateParameter), "JWKS must not contain $privateParameter")
        }

        val loginResponse = mockMvc.perform(login("admin", "test-password"))
            .andExpect(status().isOk)
            .andReturn()
            .response
        val accessToken = Regex("\"access_token\":\"([^\"]+)\"")
            .find(loginResponse.contentAsString)?.groupValues?.get(1)
            ?: error("Successful login did not return an access token")
        val jwt = SignedJWT.parse(accessToken)
        assertTrue(jwt.verify(RSASSAVerifier(key.toRSAPublicKey())))
        assertEquals(jwt.header.keyID, key.keyID)
    }

    @Test
    fun `login response does not disclose submitted credentials`() {
        val response = mockMvc.perform(login("admin", "test-password"))
            .andExpect(status().isOk)
            .andReturn()
            .response

        assertFalse(response.contentAsString.contains("test-password"))
    }

    private fun login(username: String, password: String) = post("/api/auth/login")
        .contentType("application/json")
        .header("X-Client-Cert-SHA256", "a".repeat(64))
        .header("X-Client-Cert-Serial", "01")
        .content("""{"username":"$username","password":"$password"}""")

    companion object {
        private val rsaKeyPair: KeyPair = KeyPairGenerator.getInstance("RSA").apply {
            initialize(2048)
        }.generateKeyPair()
        private val privateKeyPath: Path = Files.createTempFile("auth-test-signing-key", ".pem").also { path ->
            val pemBody = Base64.getMimeEncoder(64, byteArrayOf('\n'.code.toByte())).encodeToString(rsaKeyPair.private.encoded)
            Files.writeString(path, "-----BEGIN PRIVATE KEY-----\n$pemBody\n-----END PRIVATE KEY-----\n")
        }

        @JvmStatic
        @DynamicPropertySource
        fun testProperties(registry: DynamicPropertyRegistry) {
            registry.add("auth.users[0].id") { "user-1" }
            registry.add("auth.users[0].username") { "admin" }
            registry.add("auth.users[0].password") { "test-password" }
            registry.add("auth.users[0].roles[0]") { "ADMIN" }
            registry.add("auth.users[0].roles[1]") { "USER" }
            registry.add("auth.jwt.private-key-path") { privateKeyPath.toString() }
            registry.add("auth.jwt.key-id") { "test-key" }
            registry.add("auth.jwt.issuer") { "authservice-test" }
            registry.add("auth.jwt.expiration-seconds") { "900" }
        }

        @JvmStatic
        @AfterAll
        fun removeTestSigningKey() {
            Files.deleteIfExists(privateKeyPath)
        }
    }
}
