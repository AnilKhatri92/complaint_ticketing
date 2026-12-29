package com.complaintticketing.ai;

import java.util.List;
import java.util.UUID;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Component;

@Component
class AiBudget {

    // Per-user keys share a Redis Cluster slot. A reservation is deliberately not
    // refunded: providers may still bill for failed or timed-out requests.
    private static final RedisScript<Long> RESERVE = RedisScript.of("""
            local used = tonumber(redis.call('GET', KEYS[1]) or '0')
            local calls = tonumber(redis.call('GET', KEYS[2]) or '0')
            local requested = tonumber(ARGV[1])
            if used + requested > tonumber(ARGV[2]) or calls >= tonumber(ARGV[3]) then
                return 0
            end
            if redis.call('INCRBY', KEYS[1], requested) == requested then
                redis.call('EXPIRE', KEYS[1], 86400)
            end
            if redis.call('INCR', KEYS[2]) == 1 then
                redis.call('EXPIRE', KEYS[2], 60)
            end
            return 1
            """, Long.class);

    private final StringRedisTemplate redis;
    private final AiProperties properties;

    AiBudget(StringRedisTemplate redis, AiProperties properties) {
        this.redis = redis;
        this.properties = properties;
    }

    boolean reserve(UUID userId, int tokenAllowance) {
        String prefix = "complaint:ai:quota:{" + userId + "}:";
        Long decision = redis.execute(RESERVE, List.of(prefix + "tokens", prefix + "calls"),
                Integer.toString(tokenAllowance), Integer.toString(properties.dailyTokenBudget()),
                Integer.toString(properties.requestsPerMinute()));
        if (decision == null) {
            throw new IllegalStateException("Missing AI quota decision");
        }
        return decision == 1;
    }
}
