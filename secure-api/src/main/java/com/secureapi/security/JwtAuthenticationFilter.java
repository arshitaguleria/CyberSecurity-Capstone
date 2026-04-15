package com.secureapi.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * JWT Authentication Filter — Intercepts every HTTP request.
 * 
 * SECURITY DECISIONS:
 * 
 * 1. OncePerRequestFilter: Ensures this filter executes exactly once per request,
 *    preventing double-authentication issues in forward/include chains.
 * 
 * 2. Bearer Token Scheme: Follows RFC 6750 — tokens are passed in the
 *    Authorization header as "Bearer <token>". This is the industry standard.
 * 
 * 3. Stateless Context: SecurityContext is set per-request and NOT persisted
 *    to HttpSession. Each request must carry a valid JWT.
 * 
 * 4. Fail-Safe: If token validation fails, the filter chain continues WITHOUT
 *    setting authentication — Spring Security will return 401 for protected endpoints.
 * 
 * THREAT MODEL:
 * - Missing/invalid token: Request proceeds unauthenticated → 401 for protected resources
 * - Expired token: Caught by JwtTokenProvider.validateToken() → 401
 * - Tampered token: Signature mismatch caught → 401
 */
@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger logger = LoggerFactory.getLogger(JwtAuthenticationFilter.class);

    private final JwtTokenProvider tokenProvider;
    private final CustomUserDetailsService userDetailsService;

    public JwtAuthenticationFilter(JwtTokenProvider tokenProvider,
                                   CustomUserDetailsService userDetailsService) {
        this.tokenProvider = tokenProvider;
        this.userDetailsService = userDetailsService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        try {
            String jwt = extractJwtFromRequest(request);

            if (StringUtils.hasText(jwt) && tokenProvider.validateToken(jwt)) {
                String username = tokenProvider.getUsernameFromToken(jwt);
                UserDetails userDetails = userDetailsService.loadUserByUsername(username);

                UsernamePasswordAuthenticationToken authentication =
                        new UsernamePasswordAuthenticationToken(
                                userDetails,
                                null, // Credentials not needed after authentication
                                userDetails.getAuthorities()
                        );
                authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

                // Set authentication in the SecurityContext for this request
                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
        } catch (Exception ex) {
            // SECURITY: Log the error but do NOT expose details to the client
            logger.error("Could not set user authentication in security context", ex);
        }

        // Continue the filter chain regardless — Spring Security will handle unauthorized access
        filterChain.doFilter(request, response);
    }

    /**
     * Extract JWT from the Authorization header.
     * Expected format: "Bearer eyJhbGciOiJIUzUxMiJ9..."
     */
    private String extractJwtFromRequest(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization");
        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) {
            return bearerToken.substring(7);
        }
        return null;
    }
}
