package com.complaintticketing.security;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import java.time.Duration;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties("complaint.security")
public record SecurityProperties(
        @NotBlank String issuer,
        @NotBlank String audience,
        @NotBlank String signingKey,
        List<String> allowedOrigins,
        boolean secureRefreshCookie,
        @Positive int loginFailureLimit,
        @NotNull Duration loginLockDuration) {

    public SecurityProperties {
        allowedOrigins = allowedOrigins == null ? List.of() : List.copyOf(allowedOrigins);
    }

    // Do not expose the signing key through the generated record representation.
    @Override
    public String toString() {
        return "SecurityProperties[issuer=" + issuer + ", audience=" + audience + "]";
    }
}
