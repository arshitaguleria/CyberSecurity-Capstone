package com.secureapi.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

/**
 * CORS (Cross-Origin Resource Sharing) Configuration
 * 
 * SECURITY DECISION:
 * - Restricts which origins can call our API
 * - In production, replace "*" with specific allowed domains
 * - Credentials are allowed for JWT cookie-based auth (optional)
 * - Only specific HTTP methods and headers are permitted
 * 
 * Without proper CORS configuration, malicious websites could
 * make cross-origin requests to our API using a user's browser session.
 */
@Configuration
public class CorsConfig {

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();

        // In production, restrict to specific origins:
        // configuration.setAllowedOrigins(List.of("https://yourdomain.com"));
        configuration.setAllowedOrigins(List.of("*"));

        // Only allow necessary HTTP methods
        configuration.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));

        // Allow Authorization header for JWT and Content-Type for JSON
        configuration.setAllowedHeaders(List.of("Authorization", "Content-Type", "X-Requested-With"));

        // Expose the Authorization header in responses
        configuration.setExposedHeaders(List.of("Authorization"));

        // Max age of pre-flight cache (1 hour)
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
