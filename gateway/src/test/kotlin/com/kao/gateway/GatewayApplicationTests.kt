package com.kao.gateway

import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status

@SpringBootTest(classes = [GatewayApplication::class])
@AutoConfigureMockMvc
@ActiveProfiles("test")
class GatewayApplicationTests {

	@Autowired
	private lateinit var mockMvc: MockMvc

	@Test
	fun contextLoads() {
	}

	@Test
	fun `protected order request without a token is unauthorized`() {
		mockMvc.perform(get("/api/orders/protected"))
			.andExpect(status().isUnauthorized)
	}

	@Test
	fun `authenticated user without the required role is forbidden`() {
		mockMvc.perform(
			get("/api/orders/protected")
				.with(jwt().jwt { builder ->
					builder.subject("user-1")
					builder.claim("roles", listOf("USER"))
				}),
		).andExpect(status().isForbidden)
	}
}
