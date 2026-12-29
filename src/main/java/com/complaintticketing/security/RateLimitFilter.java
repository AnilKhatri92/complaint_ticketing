package com.complaintticketing.security;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.complaintticketing.web.ApiProblems;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.distributed.ExpirationAfterWriteStrategy;
import io.github.bucket4j.distributed.proxy.AbstractProxyManagerBuilder;
import io.github.bucket4j.redis.lettuce.Bucket4jLettuce;
import io.lettuce.core.api.async.RedisAsyncCommands;
import io.lettuce.core.cluster.api.async.RedisAdvancedClusterAsyncCommands;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

final class RateLimitFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(RateLimitFilter.class);
    private static final List<Rule> RULES = List.of(
            Rule.post("login", AuthController.BASE_PATH + "/login", 10, false),
            Rule.post("refresh", AuthController.BASE_PATH + "/refresh", 30, false),
            Rule.post("create-ticket", "/api/v1/tickets", 15, true),
            Rule.post("upload", "/api/v1/tickets/{ticketId}/attachments", 8, true)
    );

    private final StringRedisTemplate redis;
    private final ApiProblems problems;

    RateLimitFilter(StringRedisTemplate redis, ApiProblems problems) {
        this.redis = redis;
        this.problems = problems;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        for (Rule rule : RULES) {
            if (rule.matcher().matches(request) && !allow(request, response, rule)) {
                return;
            }
        }
        chain.doFilter(request, response);
    }

    private boolean allow(HttpServletRequest request, HttpServletResponse response, Rule rule) throws IOException {
        String key = "complaint:rate:v1:" + rule.name() + ":" + clientKey(request, rule);
        ConsumptionProbe probe;
        try {
            probe = redis.execute((RedisCallback<ConsumptionProbe>) connection ->
                    proxyBuilder(connection.getNativeConnection())
                            .requestTimeout(Duration.ofSeconds(2))
                            .expirationAfterWrite(ExpirationAfterWriteStrategy.fixedTimeToLive(Duration.ofMinutes(2)))
                            .build().builder().build(key.getBytes(UTF_8), rule::bucket)
                            .tryConsumeAndReturnRemaining(1));
        } catch (RuntimeException ex) {
            log.warn("Distributed rate limiter unavailable for {}: {}", rule.name(), ex.getClass().getSimpleName());
            problems.write(response, HttpStatus.SERVICE_UNAVAILABLE, "Request throttling is temporarily unavailable.");
            return false;
        }

        if (probe.isConsumed()) {
            return true;
        }
        long seconds = Duration.ofNanos(probe.getNanosToWaitForRefill()).toSeconds();
        response.setHeader(HttpHeaders.RETRY_AFTER, Long.toString(seconds + 1));
        problems.write(response, HttpStatus.TOO_MANY_REQUESTS, "Too many requests. Retry after the indicated delay.");
        return false;
    }

    private static String clientKey(HttpServletRequest request, Rule rule) {
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        if (rule.perAccount() && authentication != null && authentication.getPrincipal() instanceof Identity user) {
            return "user:" + user.id();
        }
        // Only use forwarded IPs if the servlet container has been configured with trusted proxies.
        return "ip:" + request.getRemoteAddr();
    }

    @SuppressWarnings("unchecked") // LettuceConnectionFactory's shared native connection uses ByteArrayCodec.
    private static AbstractProxyManagerBuilder<byte[], ?, ?> proxyBuilder(Object nativeConnection) {
        if (nativeConnection instanceof RedisAdvancedClusterAsyncCommands<?, ?> cluster) {
            return Bucket4jLettuce.casBasedBuilder((RedisAdvancedClusterAsyncCommands<byte[], byte[]>) cluster);
        }
        if (nativeConnection instanceof RedisAsyncCommands<?, ?> standalone) {
            return Bucket4jLettuce.casBasedBuilder((RedisAsyncCommands<byte[], byte[]>) standalone);
        }
        throw new IllegalStateException("Rate limiting requires Lettuce Redis commands");
    }

    private record Rule(String name, RequestMatcher matcher, BucketConfiguration bucket, boolean perAccount) {

        static Rule post(String name, String path, int requestsPerMinute, boolean perAccount) {
            var matcher = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, path);
            var configuration = BucketConfiguration.builder().addLimit(limit ->
                    limit.capacity(requestsPerMinute).refillGreedy(requestsPerMinute, Duration.ofMinutes(1))).build();
            return new Rule(name, matcher, configuration, perAccount);
        }
    }
}
