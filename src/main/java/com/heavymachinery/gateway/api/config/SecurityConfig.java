package com.heavymachinery.gateway.api.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;

/**
 * Security configuration for the API Gateway.
 * 
 * IMPORTANT: The gateway uses a GlobalFilter (JwtAuthenticationFilter) to handle
 * JWT validation and user identity injection. Spring Security here is configured
 * to PERMIT ALL requests so that our custom filter can process them.
 * 
 * Authentication and authorization logic is in JwtAuthenticationFilter, not here.
 */
@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

	/**
	 * Permit all requests to pass through to the gateway filters and routes.
	 * JWT validation is handled by JwtAuthenticationFilter (GlobalFilter).
	 */
	@Bean
	public SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
		http
			.csrf(csrf -> csrf.disable())  // Disable CSRF (we use JWT)
			.authorizeExchange(auth -> auth
				.anyExchange().permitAll()  // Allow all requests (filtered by JwtAuthenticationFilter)
			)
			.httpBasic(httpBasic -> httpBasic.disable())  // Disable Basic Auth
			.formLogin(formLogin -> formLogin.disable());  // Disable Form Login

		return http.build();
	}
}
