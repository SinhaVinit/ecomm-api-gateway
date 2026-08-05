package com.heavymachinery.gateway.api.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import jakarta.annotation.PostConstruct;
import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

@Component
public class GatewayJwtValidator {

	private final String secret;
	private SecretKey key;

	public GatewayJwtValidator(@Value("${gateway.jwt.secret}") String secret) {
		this.secret = secret;
	}

	@PostConstruct
	public void init() {
		if (secret == null || secret.isBlank()) {
			throw new IllegalStateException("JWT secret must be configured via gateway.jwt.secret or GATEWAY_JWT_SECRET");
		}
		this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
	}

	public Claims extractClaims(String token) {
		return Jwts.parser()
				.setSigningKey(key)
				.build()
				.parseClaimsJws(token)
				.getBody();
	}

	public String generateFingerprintHash(String ipAddress, String userAgent) {
		try {
			String rawData = ipAddress + "|" + userAgent;
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			byte[] hashBytes = digest.digest(rawData.getBytes(StandardCharsets.UTF_8));
			return Base64.getEncoder().encodeToString(hashBytes);
		} catch (NoSuchAlgorithmException e) {
			throw new RuntimeException("Failed to generate gateway fingerprint hash", e);
		}
	}
}