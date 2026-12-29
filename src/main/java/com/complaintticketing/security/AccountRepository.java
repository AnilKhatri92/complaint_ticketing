package com.complaintticketing.security;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
class AccountRepository {

    private static final String SELECT_ACCOUNT = """
            SELECT id, password_hash, enabled, failed_login_attempts, locked_until
            FROM users
            """;

    private final JdbcClient jdbc;

    AccountRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    Optional<Account> findByEmail(String email) {
        return jdbc.sql(SELECT_ACCOUNT + " WHERE lower(email) = lower(?)")
                .param(email).query(Account.class).optional();
    }

    Optional<Account> lock(UUID id) {
        return jdbc.sql(SELECT_ACCOUNT + " WHERE id = ? FOR UPDATE")
                .param(id).query(Account.class).optional();
    }

    void saveLoginState(UUID id, int failedAttempts, Instant lockedUntil) {
        OffsetDateTime expiry = lockedUntil == null ? null : lockedUntil.atOffset(ZoneOffset.UTC);
        jdbc.sql("""
                UPDATE users SET failed_login_attempts = ?, locked_until = ?, updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """).param(failedAttempts).param(expiry).param(id).update();
    }

    Optional<Identity> findIdentity(UUID userId, UUID sessionId) {
        // The family root is the durable session revocation marker.
        return jdbc.sql("""
                SELECT u.id, u.email, u.display_name, u.department_id,
                       ARRAY(SELECT r.name FROM roles r JOIN user_roles ur ON ur.role_id = r.id
                             WHERE ur.user_id = u.id ORDER BY r.name) AS roles
                FROM users u
                JOIN refresh_tokens root ON root.user_id = u.id
                WHERE u.id = ? AND u.enabled AND root.family_id = ?
                  AND root.parent_token_id IS NULL AND root.revoked_at IS NULL
                  AND root.expires_at > CURRENT_TIMESTAMP
                """).param(userId).param(sessionId).query((rs, row) -> {
                    var roles = rs.getArray("roles");
                    try {
                        return new Identity(rs.getObject("id", UUID.class), rs.getString("email"),
                                rs.getString("display_name"), rs.getObject("department_id", UUID.class),
                                List.of((String[]) roles.getArray()));
                    } finally {
                        roles.free();
                    }
                }).optional();
    }

    record Account(UUID id, String passwordHash, boolean enabled, int failedLoginAttempts,
                   OffsetDateTime lockedUntil) {

        boolean isLocked(Instant now) {
            return lockedUntil != null && lockedUntil.toInstant().isAfter(now);
        }
    }
}
