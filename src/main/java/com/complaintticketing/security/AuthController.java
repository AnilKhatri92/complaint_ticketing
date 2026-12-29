package com.complaintticketing.security;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.time.Duration;
import java.time.Instant;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping(AuthController.BASE_PATH)
class AuthController {

    static final String BASE_PATH = "/api/v1/auth";
    private static final String REFRESH_COOKIE = "complaint_refresh";

    private final LoginService logins;
    private final RefreshTokenService refreshTokens;
    private final JwtService jwt;
    private final SecurityProperties properties;

    AuthController(LoginService logins, RefreshTokenService refreshTokens, JwtService jwt,
                   SecurityProperties properties) {
        this.logins = logins;
        this.refreshTokens = refreshTokens;
        this.jwt = jwt;
        this.properties = properties;
    }

    @PostMapping(path = "/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    ResponseEntity<JwtService.AccessToken> login(@Valid @RequestBody LoginRequest credentials) {
        return authenticate(logins.login(credentials.email(), credentials.password()));
    }

    @PostMapping("/refresh")
    ResponseEntity<JwtService.AccessToken> refresh(@CookieValue(name = REFRESH_COOKIE, required = false) String token) {
        return authenticate(refreshTokens.rotate(token));
    }

    @PostMapping("/logout")
    ResponseEntity<Void> logout(@CookieValue(name = REFRESH_COOKIE, required = false) String token) {
        refreshTokens.logout(token);
        return ResponseEntity.noContent().cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, cookie("", 0)).build();
    }

    @GetMapping("/me")
    @PreAuthorize("isAuthenticated()")
    ResponseEntity<Identity> me(@AuthenticationPrincipal Identity identity) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(identity);
    }

    private ResponseEntity<JwtService.AccessToken> authenticate(RefreshTokenService.Session session) {
        if (session == null) {
            throw new BadCredentialsException("Authentication failed");
        }
        JwtService.AccessToken access = jwt.issue(session);
        long maxAge = Math.max(0, Duration.between(Instant.now(), session.expiresAt().toInstant()).toSeconds());
        return ResponseEntity.ok().cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, cookie(session.refreshToken(), maxAge)).body(access);
    }

    private String cookie(String token, long maxAgeSeconds) {
        return ResponseCookie.from(REFRESH_COOKIE, token)
                .httpOnly(true)
                .secure(properties.secureRefreshCookie())
                .sameSite("Strict")
                .path(BASE_PATH)
                .maxAge(maxAgeSeconds)
                .build().toString();
    }

    record LoginRequest(@NotBlank @Email @Size(max = 254) String email,
                        @NotBlank @Size(max = 72) String password) {

        @Override
        public String toString() {
            return "LoginRequest[redacted]";
        }
    }
}
