package com.complaintticketing.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.dao.DataAccessException;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Service;

@Service
class JwtService {

    private static final Duration ACCESS_LIFETIME = Duration.ofMinutes(15);
    private static final OAuth2Error INVALID_TOKEN = new OAuth2Error("invalid_token");

    private final SecurityProperties properties;
    private final AccountRepository accounts;
    private final RefreshTokenService refreshTokens;
    private final JwtEncoder encoder;
    private final JwtDecoder decoder;

    JwtService(SecurityProperties properties, AccountRepository accounts, RefreshTokenService refreshTokens) {
        this.properties = properties;
        this.accounts = accounts;
        this.refreshTokens = refreshTokens;
        SecretKey key = signingKey(properties.signingKey());
        this.encoder = NimbusJwtEncoder.withSecretKey(key).algorithm(MacAlgorithm.HS256).build();

        NimbusJwtDecoder verifier = NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
        verifier.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                new JwtIssuerValidator(properties.issuer()),
                new JwtTimestampValidator(Duration.ZERO),
                jwt -> jwt.getExpiresAt() != null && jwt.getAudience() != null
                        && jwt.getAudience().contains(properties.audience())
                        ? OAuth2TokenValidatorResult.success()
                        : OAuth2TokenValidatorResult.failure(INVALID_TOKEN)));
        this.decoder = verifier;
    }

    JwtDecoder decoder() {
        return decoder;
    }

    AccessToken issue(RefreshTokenService.Session session) {
        Instant now = Instant.now();
        Instant expiry = now.plus(ACCESS_LIFETIME);
        Instant sessionExpiry = session.expiresAt().toInstant();
        if (expiry.isAfter(sessionExpiry)) {
            expiry = sessionExpiry;
        }

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(properties.issuer())
                .audience(List.of(properties.audience()))
                .subject(session.userId().toString())
                .id(UUID.randomUUID().toString())
                .claim("sid", session.familyId().toString())
                .issuedAt(now)
                .expiresAt(expiry)
                .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).type("JWT").build();
        Jwt signed = encoder.encode(JwtEncoderParameters.from(header, claims));
        return new AccessToken(signed.getTokenValue(), "Bearer", Math.max(0, Duration.between(now, expiry).toSeconds()));
    }

    AbstractAuthenticationToken authenticate(Jwt jwt) {
        UUID userId = uuidClaim(jwt.getSubject());
        UUID sessionId = uuidClaim(jwt.getClaimAsString("sid"));
        if (refreshTokens.isCachedRevoked(sessionId)) {
            throw new OAuth2AuthenticationException(INVALID_TOKEN);
        }

        Identity identity;
        try {
            identity = accounts.findIdentity(userId, sessionId)
                    .orElseThrow(() -> new OAuth2AuthenticationException(INVALID_TOKEN));
        } catch (DataAccessException ex) {
            throw new OAuth2AuthenticationException(new OAuth2Error("temporarily_unavailable"), ex);
        }
        var authorities = identity.roles().stream().map(role -> new SimpleGrantedAuthority("ROLE_" + role)).toList();
        return UsernamePasswordAuthenticationToken.authenticated(identity, null, authorities);
    }

    private static UUID uuidClaim(String value) {
        if (value == null || value.length() != 36) {
            throw new OAuth2AuthenticationException(INVALID_TOKEN);
        }
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException ex) {
            throw new OAuth2AuthenticationException(INVALID_TOKEN);
        }
    }

    private static SecretKey signingKey(String encoded) {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(encoded);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("JWT_SIGNING_KEY must be Base64 encoded");
        }
        if (bytes.length < 32) {
            throw new IllegalArgumentException("JWT_SIGNING_KEY must contain at least 32 random bytes");
        }
        return new SecretKeySpec(bytes, "HmacSHA256");
    }

    record AccessToken(String accessToken, String tokenType, long expiresIn) {

        @Override
        public String toString() {
            return "AccessToken[tokenType=" + tokenType + ", expiresIn=" + expiresIn + "]";
        }
    }
}
