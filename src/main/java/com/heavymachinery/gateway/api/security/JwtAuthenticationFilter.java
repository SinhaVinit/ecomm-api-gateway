package com.heavymachinery.gateway.api.security;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

@Component
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {

    private final ReactiveStringRedisTemplate redisTemplate;
    private final GatewayJwtValidator jwtValidator;

    public JwtAuthenticationFilter(ReactiveStringRedisTemplate redisTemplate, GatewayJwtValidator jwtValidator) {
        this.redisTemplate = redisTemplate;
        this.jwtValidator = jwtValidator;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        String path = request.getURI().getPath();

        // Skip OPTIONS preflight and auth endpoints
        if (HttpMethod.OPTIONS.equals(request.getMethod()) || path.startsWith("/api/auth/")) {
            return chain.filter(exchange);
        }

        // 1. CSRF Token Header Check
        String csrfHeader = request.getHeaders().getFirst("X-CSRF-TOKEN");
        if (csrfHeader == null || csrfHeader.isBlank()) {
            return onError(exchange, "Missing or Invalid CSRF Token", HttpStatus.FORBIDDEN);
        }

        // 2. Extract Opaque Cookie
        HttpCookie accessCookie = request.getCookies().getFirst("ACCESS_TOKEN");
        if (accessCookie == null || accessCookie.getValue().isBlank()) {
            return onError(exchange, "Missing Session Cookie", HttpStatus.UNAUTHORIZED);
        }

        String opaqueToken = accessCookie.getValue();

        // 3. Reactive Redis Token Swap
        return redisTemplate.opsForValue().get("SESSION:" + opaqueToken)
            .switchIfEmpty(Mono.error(new IllegalStateException("EXPIRED_SESSION")))
            .flatMap(sessionJson -> {
                try {
                    String storedCsrf = extractField(sessionJson, "csrf");
                    String storedFingerprint = extractField(sessionJson, "fingerprint");
                    String rawJwt = extractField(sessionJson, "jwt");

                    if (!csrfHeader.equals(storedCsrf)) {
                        return onError(exchange, "CSRF Token Mismatch", HttpStatus.FORBIDDEN);
                    }

                    String currentFingerprint = computeFingerprint(request);
                    if (!currentFingerprint.equals(storedFingerprint)) {
                        redisTemplate.opsForValue().delete("SESSION:" + opaqueToken).subscribe();
                        return onError(exchange, "Invalid Client Fingerprint. Session hijacked.", HttpStatus.FORBIDDEN);
                    }

                    var claims = jwtValidator.extractClaims(rawJwt);
                    String userId = claims.get("user_id", String.class);
                    String role = claims.get("role", String.class);

                    ServerHttpRequest modifiedRequest = request.mutate()
                            .header("X-User-Id", userId)
                            .header("X-User-Role", role != null ? role : "")
                            .build();

                    return chain.filter(exchange.mutate().request(modifiedRequest).build());
                } catch (Exception e) {
                    return onError(exchange, "Invalid JWT Session", HttpStatus.UNAUTHORIZED);
                }
            })
            .onErrorResume(IllegalStateException.class,
                e -> onError(exchange, "Session Expired or Invalidated", HttpStatus.UNAUTHORIZED));
    }

    private String computeFingerprint(ServerHttpRequest request) {
        try {
            String ip = request.getRemoteAddress() != null
                    ? request.getRemoteAddress().getAddress().getHostAddress() : "UNKNOWN";
            String userAgent = request.getHeaders().getFirst("User-Agent");
            String raw = ip + "|" + (userAgent != null ? userAgent : "");
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return "";
        }
    }

    private String extractField(String json, String key) {
        int keyIdx = json.indexOf("\"" + key + "\"");
        if (keyIdx == -1) return "";
        int start = json.indexOf("\"", keyIdx + key.length() + 3) + 1;
        int end = json.indexOf("\"", start);
        return json.substring(start, end);
    }

    private Mono<Void> onError(ServerWebExchange exchange, String err, HttpStatus status) {
        exchange.getResponse().setStatusCode(status);
        exchange.getResponse().getHeaders().add("Content-Type", "application/json");
        String body = "{\"error\":\"" + err + "\"}";
        return exchange.getResponse().writeWith(
                Mono.just(exchange.getResponse().bufferFactory().wrap(body.getBytes(StandardCharsets.UTF_8))));
    }

    @Override
    public int getOrder() {
        return -1;
    }
}
