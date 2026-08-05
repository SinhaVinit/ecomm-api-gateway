package com.heavymachinery.gateway.api.security;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;

class GatewayJwtValidatorTests {

    private static final String SECRET = "HeavyMachinerySuperSecretKeyForJWTTokenGeneration2026SecureString!";
    private GatewayJwtValidator jwtValidator;

    @BeforeEach
    void setUp() {
        jwtValidator = new GatewayJwtValidator(SECRET);
        jwtValidator.init();
    }

    @Test
    void extractClaims_returnsClaimsForValidToken() {
        SecretKey key = Keys.hmacShaKeyFor(SECRET.getBytes(StandardCharsets.UTF_8));
        String token = Jwts.builder()
                .claim("user_id", "123")
                .claim("role", "ADMIN")
                .setExpiration(new Date(System.currentTimeMillis() + 60_000))
                .signWith(key)
                .compact();

        assertThat(jwtValidator.extractClaims(token).get("user_id", String.class)).isEqualTo("123");
        assertThat(jwtValidator.extractClaims(token).get("role", String.class)).isEqualTo("ADMIN");
    }
}
