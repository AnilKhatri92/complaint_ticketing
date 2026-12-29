package com.complaintticketing.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

@Service
class RefreshTokenService {

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenService.class);
    private static final Duration SESSION_LIFETIME = Duration.ofDays(7);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Pattern TOKEN_FORMAT = Pattern.compile("[A-Za-z0-9_-]{43}");

    private final JdbcClient jdbc;
    private final AccountRepository accounts;
    private final TransactionTemplate transactions;
    private final StringRedisTemplate redis;

    RefreshTokenService(JdbcClient jdbc, AccountRepository accounts,
                        TransactionTemplate transactions, StringRedisTemplate redis) {
        this.jdbc = jdbc;
        this.accounts = accounts;
        this.transactions = transactions;
        this.redis = redis;
    }

    // Called in the login transaction while holding the account lock.
    Session create(UUID userId) {
        OffsetDateTime now = utcNow();
        Token root = new Token(UUID.randomUUID(), userId, UUID.randomUUID(),
                now.plus(SESSION_LIFETIME), null, null);
        return insert(root, null, now);
    }

    Session rotate(String rawToken) {
        Outcome outcome = transactions.execute(status -> withLockedToken(rawToken, this::rotateLocked));
        cacheRevocation(outcome.revoked());
        return outcome.session();
    }

    void logout(String rawToken) {
        Outcome outcome = transactions.execute(status ->
                withLockedToken(rawToken, (account, token, now) -> revoke(token, now)));
        cacheRevocation(outcome.revoked());
    }

    boolean isCachedRevoked(UUID sessionId) {
        try {
            return Boolean.TRUE.equals(redis.hasKey(cacheKey(sessionId)));
        } catch (DataAccessException ex) {
            // A cache miss or outage always falls back to the authoritative database.
            return false;
        }
    }

    private Outcome withLockedToken(String rawToken, LockedTokenAction action) {
        if (rawToken == null || !TOKEN_FORMAT.matcher(rawToken).matches()) {
            return Outcome.REJECTED;
        }

        byte[] tokenHash = hash(rawToken);
        Optional<Token> initial = find(tokenHash);
        if (initial.isEmpty()) {
            return Outcome.REJECTED;
        }
        // All family mutations acquire the same account lock first, then reread the token.
        return accounts.lock(initial.get().userId())
                .flatMap(account -> find(tokenHash).map(token -> action.apply(account, token, utcNow())))
                .orElse(Outcome.REJECTED);
    }

    private Outcome rotateLocked(AccountRepository.Account account, Token token, OffsetDateTime now) {
        if (!token.expiresAt().isAfter(now) || token.revokedAt() != null) {
            return Outcome.REJECTED;
        }
        if (token.consumedAt() != null) {
            log.warn("Refresh token reuse detected for session {}", token.familyId());
            return revoke(token, now);
        }
        if (!account.enabled() || account.isLocked(now.toInstant())) {
            return Outcome.REJECTED;
        }

        jdbc.sql("UPDATE refresh_tokens SET consumed_at = ? WHERE id = ?")
                .param(now).param(token.id()).update();
        Token child = new Token(UUID.randomUUID(), token.userId(), token.familyId(),
                token.expiresAt(), null, null);
        return new Outcome(insert(child, token.id(), now), null);
    }

    private Outcome revoke(Token token, OffsetDateTime now) {
        if (!token.expiresAt().isAfter(now) || token.revokedAt() != null) {
            return Outcome.REJECTED;
        }
        jdbc.sql("UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL")
                .param(now).param(token.familyId()).update();
        return new Outcome(null, token);
    }

    private Optional<Token> find(byte[] tokenHash) {
        return jdbc.sql("""
                SELECT id, user_id, family_id, expires_at, consumed_at, revoked_at
                FROM refresh_tokens WHERE token_hash = ?
                """).param(tokenHash).query(Token.class).optional();
    }

    private Session insert(Token token, UUID parentId, OffsetDateTime now) {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        String raw = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        jdbc.sql("""
                INSERT INTO refresh_tokens (id, user_id, family_id, parent_token_id, token_hash, issued_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """).param(token.id()).param(token.userId()).param(token.familyId()).param(parentId)
                .param(hash(raw)).param(now).param(token.expiresAt()).update();
        return new Session(token.userId(), token.familyId(), raw, token.expiresAt());
    }

    private void cacheRevocation(Token token) {
        if (token == null) {
            return;
        }
        Duration remaining = Duration.between(utcNow(), token.expiresAt());
        if (!remaining.isNegative() && !remaining.isZero()) {
            try {
                redis.opsForValue().set(cacheKey(token.familyId()), "1", remaining);
            } catch (DataAccessException ex) {
                log.warn("Redis revocation cache unavailable; revocation persisted in PostgreSQL");
            }
        }
    }

    private static OffsetDateTime utcNow() {
        return OffsetDateTime.now(ZoneOffset.UTC);
    }

    private static String cacheKey(UUID sessionId) {
        return "complaint:auth:revoked:" + sessionId;
    }

    private static byte[] hash(String token) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    @FunctionalInterface
    private interface LockedTokenAction {
        Outcome apply(AccountRepository.Account account, Token token, OffsetDateTime now);
    }

    record Session(UUID userId, UUID familyId, String refreshToken, OffsetDateTime expiresAt) {

        @Override
        public String toString() {
            return "Session[userId=" + userId + ", familyId=" + familyId + ", expiresAt=" + expiresAt + "]";
        }
    }

    private record Token(UUID id, UUID userId, UUID familyId, OffsetDateTime expiresAt,
                         OffsetDateTime consumedAt, OffsetDateTime revokedAt) {}

    private record Outcome(Session session, Token revoked) {

        private static final Outcome REJECTED = new Outcome(null, null);
    }
}
