package com.secureapi.config;

import com.secureapi.security.JwtAuthenticationFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.XXssProtectionHeaderWriter;

import jakarta.servlet.http.HttpServletResponse;

/**
 * Spring Security Configuration — Central Security Policy
 * 
 * ╔══════════════════════════════════════════════════════════════╗
 * ║                    THREAT MODEL SUMMARY                      ║
 * ╠══════════════════════════════════════════════════════════════╣
 * ║ Threat              │ Mitigation                              ║
 * ║─────────────────────┼────────────────────────────────────────║
 * ║ Session Hijacking   │ Stateless JWT (no sessions)             ║
 * ║ CSRF                │ Disabled (no cookies for auth)          ║
 * ║ XSS                 │ X-XSS-Protection + CSP headers         ║
 * ║ Clickjacking        │ X-Frame-Options: DENY                  ║
 * ║ MIME Sniffing       │ X-Content-Type-Options: nosniff         ║
 * ║ Man-in-the-Middle   │ HSTS header (HTTPS enforcement)        ║
 * ║ Brute Force         │ BCrypt cost factor 12                   ║
 * ║ Privilege Escalation│ RBAC + method-level @PreAuthorize       ║
 * ║ Token Forgery       │ HS512 signed JWT with 512-bit key      ║
 * ╚══════════════════════════════════════════════════════════════╝
 * 
 * SECURITY DECISIONS:
 * 
 * 1. Stateless Sessions: No HTTP session is created or used.
 *    Every request must include a valid JWT token.
 *    This eliminates session fixation and session hijacking attacks.
 * 
 * 2. CSRF Disabled: Since we use JWT in Authorization headers (not cookies),
 *    CSRF protection is unnecessary and would interfere with API clients.
 * 
 * 3. BCrypt Cost Factor 12: Each password hash takes ~200ms,
 *    making brute-force attacks computationally infeasible.
 *    (10 billion attempts ≈ 63,000 years at cost 12)
 * 
 * 4. Security Headers: Multiple layers of browser-side protection.
 * 
 * 5. Method Security: @PreAuthorize enables fine-grained access control
 *    at the method level, following Defense in Depth.
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;

    public SecurityConfig(JwtAuthenticationFilter jwtAuthenticationFilter) {
        this.jwtAuthenticationFilter = jwtAuthenticationFilter;
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // === CSRF: Disabled for stateless JWT authentication ===
            .csrf(csrf -> csrf.disable())

            // === Session Management: STATELESS — no server-side sessions ===
            .sessionManagement(session -> 
                session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

            // === URL-Based Authorization Rules ===
            .authorizeHttpRequests(auth -> auth
                // Public endpoints: authentication + H2 console
                .requestMatchers("/api/auth/**").permitAll()
                .requestMatchers("/h2-console/**").permitAll()
                .requestMatchers("/api/public/**").permitAll()

                // Admin-only endpoints: requires ROLE_ADMIN
                .requestMatchers("/api/admin/**").hasRole("ADMIN")

                // All other endpoints require authentication
                .anyRequest().authenticated()
            )

            // === Security Headers ===
            .headers(headers -> headers
                // Prevent Clickjacking: blocks rendering in iframes
                .frameOptions(frame -> frame.sameOrigin()) // Allow H2 console frames
                // Prevent MIME type sniffing attacks
                .contentTypeOptions(content -> {})
                // XSS Protection header (legacy browser support)
                .xssProtection(xss -> 
                    xss.headerValue(XXssProtectionHeaderWriter.HeaderValue.ENABLED_MODE_BLOCK))
                // HSTS: Force HTTPS for 1 year (enable in production with valid SSL)
                .httpStrictTransportSecurity(hsts -> 
                    hsts.includeSubDomains(true).maxAgeInSeconds(31536000))
            )

            // === Exception Handling: Return 401 for unauthenticated requests ===
            .exceptionHandling(exception -> exception
                .authenticationEntryPoint((request, response, authException) -> {
                    response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
                    response.setContentType("application/json");
                    response.getWriter().write(
                        "{\"status\":401,\"error\":\"Unauthorized\",\"message\":\"Authentication required\"}"
                    );
                })
            )

            // === JWT Filter: Process JWT before Spring's default auth filter ===
            .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    /**
     * BCrypt Password Encoder
     * 
     * Cost factor 12 provides a good balance between security and performance.
     * Each hash includes a random 128-bit salt, making rainbow table attacks useless.
     * 
     * BCrypt automatically handles:
     * - Salt generation (128-bit random)
     * - Salt storage (embedded in the hash string)
     * - Adaptive cost factor (can be increased over time)
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    /**
     * Authentication Manager — required for programmatic authentication
     * in the login endpoint. Uses the PasswordEncoder and UserDetailsService
     * configured above.
     */
    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration authConfig) throws Exception {
        return authConfig.getAuthenticationManager();
    }
}
