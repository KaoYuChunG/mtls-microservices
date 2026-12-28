package com.kao.authservice

import org.springframework.security.crypto.password.PasswordEncoder
import java.util.UUID

data class AuthenticatedUser(
    val id: String,
    val roles: List<String>,
)

class InMemoryUserStore(
    users: List<AuthProperties.User>,
    private val passwordEncoder: PasswordEncoder,
) {
    private data class UserRecord(
        val id: String,
        val passwordHash: String,
        val roles: List<String>,
        val enabled: Boolean,
    )

    private val dummyPasswordHash = passwordEncoder.encode(UUID.randomUUID().toString())
    private val usersByUsername: Map<String, UserRecord>

    init {
        require(users.isNotEmpty()) { "Configure at least one auth.users entry" }

        val entries = users.map { user ->
            require(user.id.isNotBlank()) { "Configured auth user id must not be blank" }
            require(user.username.isNotBlank()) { "Configured auth username must not be blank" }
            require(user.password.isNotBlank()) { "Configured auth password must not be blank" }
            require(user.roles.isNotEmpty() && user.roles.all(String::isNotBlank)) {
                "Configured auth user must have at least one non-blank role"
            }

            user.username.trim() to UserRecord(
                id = user.id,
                passwordHash = passwordEncoder.encode(user.password)
                    ?: throw IllegalStateException("Password encoder returned no encoded password"),
                roles = user.roles.toList(),
                enabled = user.enabled,
            )
        }

        require(entries.map { it.first }.distinct().size == entries.size) {
            "Configured auth usernames must be unique"
        }
        require(entries.map { it.second.id }.distinct().size == entries.size) {
            "Configured auth user ids must be unique"
        }
        usersByUsername = entries.toMap()
    }

    fun authenticate(username: String, password: String): AuthenticatedUser? {
        val user = usersByUsername[username.trim()]
        val passwordMatches = passwordEncoder.matches(password, user?.passwordHash ?: dummyPasswordHash)
        if (!passwordMatches || user == null || !user.enabled) {
            return null
        }

        return AuthenticatedUser(user.id, user.roles)
    }
}
