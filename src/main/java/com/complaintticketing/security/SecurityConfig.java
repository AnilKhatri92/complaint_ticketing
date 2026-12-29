package com.complaintticketing.security;

import com.complaintticketing.web.ApiProblems;
import java.io.IOException;
import java.net.URI;
import java.util.List;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.DefaultCorsProcessor;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;
import org.springframework.web.filter.CorsFilter;

@Configuration(proxyBeanMethods = false)
@EnableMethodSecurity
@EnableConfigurationProperties(SecurityProperties.class)
class SecurityConfig {

    private static final String CSRF_HEADER = "X-CSRF-Protection";
    private static final RequestMatcher AUTH_MUTATIONS = new OrRequestMatcher(
            authPost("/login"), authPost("/refresh"), authPost("/logout"));
    private static final String CONTENT_SECURITY_POLICY =
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                    + "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http, JwtService jwt, SecurityProperties properties,
                                           StringRedisTemplate redis, ApiProblems problems) throws Exception {
        AuthenticationEntryPoint unauthorized = entryPoint(problems);
        AccessDeniedHandler forbidden = (request, response, failure) ->
                problems.write(response, HttpStatus.FORBIDDEN, "Access is denied.");
        var bearerResolver = new DefaultBearerTokenResolver();

        return http
                // Bearer tokens are never read from cookies. The only cookie-backed mutations require a
                // non-simple request header, which a cross-origin browser can send only after CORS approval.
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .headers(headers -> headers
                        .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31536000))
                        .contentSecurityPolicy(csp -> csp.policyDirectives(CONTENT_SECURITY_POLICY)))
                .exceptionHandling(errors -> errors.authenticationEntryPoint(unauthorized).accessDeniedHandler(forbidden))
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(AUTH_MUTATIONS).permitAll()
                        .requestMatchers(HttpMethod.GET, AuthController.BASE_PATH + "/me").authenticated()
                        .requestMatchers(HttpMethod.GET, "/actuator/health", "/actuator/health/liveness",
                                "/actuator/health/readiness", "/v3/api-docs/**", "/swagger-ui.html",
                                "/swagger-ui/**").permitAll()
                        .requestMatchers("/actuator/prometheus", "/api/v1/admin/**").hasRole("ADMIN")
                        .requestMatchers("/api/v1/tickets/**").hasAnyRole("COMPLAINANT", "AGENT", "ADMIN")
                        .anyRequest().denyAll())
                .oauth2ResourceServer(oauth -> oauth
                        .bearerTokenResolver(request -> AUTH_MUTATIONS.matches(request)
                                ? null : bearerResolver.resolve(request))
                        .authenticationEntryPoint(unauthorized)
                        .accessDeniedHandler(forbidden)
                        .jwt(config -> config.decoder(jwt.decoder()).jwtAuthenticationConverter(jwt::authenticate)))
                .addFilterAt(corsFilter(properties, problems), CorsFilter.class)
                .addFilterBefore(authCsrfGuard(problems), BearerTokenAuthenticationFilter.class)
                .addFilterAfter(new RateLimitFilter(redis, problems), BearerTokenAuthenticationFilter.class)
                .build();
    }

    private static Filter authCsrfGuard(ApiProblems problems) {
        return (request, response, chain) -> {
            HttpServletRequest httpRequest = (HttpServletRequest) request;
            if (AUTH_MUTATIONS.matches(httpRequest) && !"1".equals(httpRequest.getHeader(CSRF_HEADER))) {
                problems.write((jakarta.servlet.http.HttpServletResponse) response,
                        HttpStatus.FORBIDDEN, "This operation requires the X-CSRF-Protection header.");
                return;
            }
            chain.doFilter(request, response);
        };
    }

    private static AuthenticationEntryPoint entryPoint(ApiProblems problems) {
        return (request, response, failure) -> {
            String challenge = "Bearer";
            if (failure instanceof OAuth2AuthenticationException oauth) {
                if ("temporarily_unavailable".equals(oauth.getError().getErrorCode())) {
                    problems.write(response, HttpStatus.SERVICE_UNAVAILABLE,
                            "Session verification is temporarily unavailable.");
                    return;
                }
                challenge = "Bearer error=\"invalid_token\"";
            }
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, challenge);
            problems.write(response, HttpStatus.UNAUTHORIZED, "Bearer authentication failed.");
        };
    }

    private static CorsFilter corsFilter(SecurityProperties properties, ApiProblems problems) {
        var config = new CorsConfiguration();
        config.setAllowedOrigins(properties.allowedOrigins().stream().map(SecurityConfig::validateOrigin).toList());
        config.setAllowedMethods(List.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of(HttpHeaders.AUTHORIZATION, HttpHeaders.CONTENT_TYPE,
                CSRF_HEADER, "X-Correlation-ID", "Idempotency-Key", "If-Match"));
        config.setExposedHeaders(List.of(HttpHeaders.LOCATION, HttpHeaders.RETRY_AFTER, "X-Correlation-ID", "ETag"));
        config.setAllowCredentials(true);
        config.setMaxAge(600L);

        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        var filter = new CorsFilter(source);
        filter.setCorsProcessor(new DefaultCorsProcessor() {
            @Override
            protected void rejectRequest(ServerHttpResponse response) throws IOException {
                problems.write(((ServletServerHttpResponse) response).getServletResponse(),
                        HttpStatus.FORBIDDEN, "This cross-origin request is not allowed.");
            }
        });
        return filter;
    }

    private static String validateOrigin(String value) {
        URI origin = URI.create(value);
        if (!List.of("http", "https").contains(origin.getScheme()) || origin.getHost() == null
                || !origin.getRawPath().isEmpty() || origin.getUserInfo() != null
                || origin.getRawQuery() != null || origin.getRawFragment() != null) {
            throw new IllegalArgumentException("CORS origins must be explicit HTTP(S) origins without paths");
        }
        return value;
    }

    private static RequestMatcher authPost(String suffix) {
        return PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, AuthController.BASE_PATH + suffix);
    }
}
