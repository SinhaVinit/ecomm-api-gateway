package com.heavymachinery.gateway.api.filter;

import com.heavymachinery.gateway.api.security.GatewayJwtValidator;
import io.jsonwebtoken.Claims;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;

@Component
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {

    private static final Logger log = LoggerFactory.getLogger(JwtAuthenticationFilter.class);
    private final GatewayJwtValidator jwtValidator;

    public JwtAuthenticationFilter(GatewayJwtValidator jwtValidator) {
        this.jwtValidator = jwtValidator;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        log.info("Inside filter method of JwtAuthenticationFilter");
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getURI().getPath();

        if (HttpMethod.OPTIONS.equals(request.getMethod()) || path.startsWith("/api/auth/")) {
            log.info("Public path or OPTIONS request detected for path: {}, bypassing JWT validation", path);
            return chain.filter(exchange);
        }

        String token = resolveToken(request);
        if (token == null || token.isBlank()) {
            log.warn("Unauthorized request to {}: Missing token", path);
            return onError(exchange, "Missing Authorization Token", HttpStatus.UNAUTHORIZED);
        }

        try {
            Claims claims = jwtValidator.extractClaims(token);
            String tokenFingerprint = claims.get("client_fingerprint", String.class);

            if (tokenFingerprint != null) {
                String currentIp = request.getRemoteAddress() != null
                        ? request.getRemoteAddress().getHostString()
                        : "unknown";
                String userAgent = request.getHeaders().getFirst(HttpHeaders.USER_AGENT);
                String currentFingerprint = jwtValidator.generateFingerprintHash(currentIp, userAgent);

                if (!currentFingerprint.equals(tokenFingerprint)) {
                    log.error("Token theft detected! Fingerprint mismatch for IP: {}", currentIp);
                    return onError(exchange, "Invalid Client Fingerprint. Session hijacked.", HttpStatus.FORBIDDEN);
                }
            }

            Object userIdClaim = claims.get("user_id");
            String userId = userIdClaim != null ? userIdClaim.toString() : "";
            String role = claims.get("role", String.class);

            if (userId.isBlank()) {
                log.warn("Unauthorized request to {}: Missing user_id claim", path);
                return onError(exchange, "Invalid Token Claims", HttpStatus.UNAUTHORIZED);
            }

            ServerHttpRequest modifiedRequest = request.mutate()
                    .header("X-User-Id", userId)
                    .header("X-User-Role", role != null ? role : "").build();

            return chain.filter(exchange.mutate().request(modifiedRequest).build());

        } catch (Exception e) {
            log.warn("Invalid or expired JWT provided.", e);
            return onError(exchange, "Invalid or Expired Token", HttpStatus.UNAUTHORIZED);
        }
    }

    private String resolveToken(ServerHttpRequest request) {
        HttpCookie accessCookie = request.getCookies().getFirst("ACCESS_TOKEN");
        return accessCookie != null ? accessCookie.getValue() : null;
    }

    // Helper method to return raw HTTP errors in a non-blocking (Reactive) way
    private Mono<Void> onError(ServerWebExchange exchange, String errMessage, HttpStatus httpStatus) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(httpStatus);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);

        String json = String.format("{\"error\":\"%s\"}", errMessage.replace("\"", "\\\""));
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        DataBuffer buffer = response.bufferFactory().wrap(bytes);
        return response.writeWith(Mono.just(buffer));
    }

    // Ensures this filter runs exceptionally early in the Gateway chain
    @Override
    public int getOrder() {
        log.info("Inside getOrder method of JwtAuthenticationFilter");
        return -1;
    }
}