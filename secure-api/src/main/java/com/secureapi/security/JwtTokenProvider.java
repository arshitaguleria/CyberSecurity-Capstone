package com.secureapi.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.stream.Collectors;

/**
 * JWT Token Provider — Core Authentication Component
 * 
 * SECURITY DECISIONS:
 * 
 * 1. Algorithm: HMAC-SHA512 (HS512) — provides 512-bit security strength.
 * This is significantly stronger than HS256 and resistant to brute-force.
 * 
 * 2. Secret Key: Loaded from application.properties (should be env variable in
 * production).
 * Minimum 64 bytes (512 bits) to satisfy HS512 requirements.
 * 
 * 3. Token Expiry: 15 minutes (900,000ms) — short-lived tokens minimize
 * the damage window if a token is compromised.
 * Production systems should implement refresh tokens for longer sessions.
 * 
 * 4. Claims: Username (subject) and roles are embedded in the token,
 * enabling stateless authentication without database lookups per request.
 * 
 * 5. Token Forgery Prevention: The HMAC signature ensures tokens cannot be
 * modified without knowledge of the secret key (integrity + authenticity).
 * 
 * THREAT MODEL:
 * - Token theft via XSS: Mitigated by HTTPOnly cookies (when applicable)
 * and short expiry times.
 * - Token replay: Mitigated by short expiry and HTTPS enforcement.
 * - Brute-force key recovery: Infeasible with 512-bit key space.
 */
@Component
public class JwtTokenProvider {

    private static final Logger logger = LoggerFactory.getLogger(JwtTokenProvider.class);

    private final SecretKey secretKey;
    private final long expirationMs;

    public JwtTokenProvider(
            @Value("${app.jwt.secret}") String jwtSecret,
            @Value("${app.jwt.expiration-ms}") long expirationMs) {
        // Derive a cryptographic key from the configured secret
        this.secretKey = Keys.hmacShaKeyFor(jwtSecret.getBytes(StandardCharsets.UTF_8));
        this.expirationMs = expirationMs;
    }

    /**
     * Generate a JWT token from an authenticated user.
     * 
     * Token payload includes:
     * - sub (subject): username
     * - roles: comma-separated authority list
     * - iat (issued at): current timestamp
     * - exp (expiration): iat + 15 minutes
     */
    public String generateToken(Authentication authentication) {
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expirationMs);

        String roles = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(","));

        return Jwts.builder()
                .subject(userDetails.getUsername())
                .claim("roles", roles)
                .issuedAt(now)
                .expiration(expiryDate)
                .signWith(secretKey, Jwts.SIG.HS512)
                .compact();
    }

    /**
     * Generate token directly from username (used after MFA verification).
     */
    public String generateTokenFromUsername(String username, String roles) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expirationMs);

        return Jwts.builder()
                .subject(username)
                .claim("roles", roles)
                .issuedAt(now)
                .expiration(expiryDate)
                .signWith(secretKey, Jwts.SIG.HS512)
                .compact();
    }

    /**
     * Extract username from a valid JWT token.
     */
    public String getUsernameFromToken(String token) {
        return Jwts.parser()
                .verifyWith(secretKey)
                .build()
                .parseSignedClaims(token)
                .getPayload()
                .getSubject();
    }

    /**
     * Validate a JWT token's signature and expiration.
     * 
     * This method catches and logs different failure reasons
     * WITHOUT leaking sensitive details to the client.
     */
    public boolean validateToken(String token) {
        try {
            Jwts.parser()
                    .verifyWith(secretKey)
                    .build()
                    .parseSignedClaims(token);
            return true;
        } catch (SecurityException ex) {
            logger.error("Invalid JWT signature — possible token tampering");
        } catch (MalformedJwtException ex) {
            logger.error("Malformed JWT token");
        } catch (ExpiredJwtException ex) {
            logger.error("Expired JWT token");
        } catch (UnsupportedJwtException ex) {
            logger.error("Unsupported JWT token");
        } catch (IllegalArgumentException ex) {
            logger.error("JWT claims string is empty");
        }
        return false;
    }
}
