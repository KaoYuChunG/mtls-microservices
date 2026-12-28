package com.kao.orderservice

import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status

@SpringBootTest(classes = [OrderserviceApplication::class])
@AutoConfigureMockMvc
@ActiveProfiles("test")
class OrderserviceApplicationTests {

	@Autowired
	private lateinit var mockMvc: MockMvc

	@Test
	fun `protected order requires identity`() {
		mockMvc.perform(get("/api/orders/protected"))
			.andExpect(status().isUnauthorized)
	}

	@Test
	fun `protected order rejects insufficient role`() {
		mockMvc.perform(
			get("/api/orders/protected")
				.header("X-User-Id", "user-1")
				.header("X-User-Roles", "USER"),
		).andExpect(status().isForbidden)
	}

	@Test
	fun `protected order accepts admin identity from gateway contract`() {
		mockMvc.perform(
			get("/api/orders/protected")
				.header("X-User-Id", "user-1")
				.header("X-User-Roles", "ADMIN"),
		)
			.andExpect(status().isOk)
			.andExpect(content().json("""{"status":"authorized","userId":"user-1","roles":["ADMIN"]}"""))
	}
}
