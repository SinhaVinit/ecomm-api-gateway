package com.heavymachinery.gateway.api.config;

import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class GatewayRouteConfig {

	@Bean
	public RouteLocator customRouteLocator(RouteLocatorBuilder builder) {
		return builder.routes()

				// Auth Service - port 8201
				.route("ecomm-api-auth", r -> r.path("/api/auth/**").uri("http://localhost:8201"))

				// Product Service - port 8202
				.route("ecomm-api-product", r -> r.path("/api/products/**").uri("http://localhost:8202"))

				// Customer Service - port 8203
				.route("ecomm-api-customer", r -> r.path("/api/customers/**").uri("http://localhost:8203"))

				// Cart Service - port 8204
				.route("ecomm-api-cart", r -> r.path("/api/cart/**").uri("http://localhost:8204"))

				// Checkout Service - port 8205
				.route("ecomm-api-checkout", r -> r.path("/api/checkout/**").uri("http://localhost:8205"))

				// Order Service - port 8206
				.route("ecomm-api-order", r -> r.path("/api/orders/**").uri("http://localhost:8206"))

				// Search Service - port 8207
				.route("ecomm-api-search", r -> r.path("/api/search/**").uri("http://localhost:8207"))

				.build();
	}
}
