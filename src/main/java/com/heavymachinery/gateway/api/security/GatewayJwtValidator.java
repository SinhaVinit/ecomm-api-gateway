package com.heavymachinery.gateway.api.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.util.Map;

@Component
public class GatewayJwtValidator {

    private final SecretKey signingKey;

    public GatewayJwtValidator(@Value("${jwt.secret:defaultSecretKeyForGatewayValidationMustBeAtLeast256BitsLong!!}") String secret) {
        this.signingKey = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
    }

    public Claims extractClaims(String rawJwt) {
        return Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(rawJwt)
                .getPayload();
    }

    public Map<String, Object> extractClaimsMap(String rawJwt) {
        Claims claims = extractClaims(rawJwt);
        return claims;
    }
}
