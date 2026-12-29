package com.complaintticketing.ai;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("ai")
record AiProperties(
        @NotNull ChatProvider provider,
        @NotNull EmbeddingProvider embeddingProvider,
        @NotNull Duration attemptTimeout,
        @Min(1) @Max(3) int maxAttempts,
        @Min(1) @Max(128) int maxConcurrentCalls,
        @Min(256) @Max(64000) int maxInputBytes,
        @Min(1) @Max(8192) int maxCompletionTokens,
        @Min(1) @Max(1000000000) int dailyTokenBudget,
        @Min(1) @Max(10000) int requestsPerMinute) {

    AiProperties {
        if (attemptTimeout == null || attemptTimeout.compareTo(Duration.ofMillis(100)) < 0
                || attemptTimeout.compareTo(Duration.ofMinutes(2)) > 0) {
            throw new IllegalArgumentException("AI attempt timeout must be between 100ms and 2m");
        }
    }

    enum ChatProvider { NONE, OPENAI, ANTHROPIC, OLLAMA }
    enum EmbeddingProvider { NONE, OPENAI, OLLAMA }
}
