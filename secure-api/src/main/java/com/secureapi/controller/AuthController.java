package com.secureapi.controller;

import com.secureapi.dto.*;
import com.secureapi.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Authentication Controller — Public Endpoints for Login, Register, and MFA
 * 
 * SECURITY DECISIONS:
 * 
 * 1. All endpoints under /api/auth/** are PUBLIC (see SecurityConfig).
 *    This is necessary because unauthenticated users need to log in.
 * 
 * 2. @Valid annotation triggers Jakarta Bean Validation on all request DTOs.
 *    Invalid input is rejected with 400 Bad Request BEFORE reaching business logic.
 *    This is the FIRST LINE OF DEFENSE against injection attacks.
 * 
 * 3. MFA endpoints (/mfa/setup, /mfa/verify) require authentication
 *    because only logged-in users should configure their own MFA.
 * 
 * 4. Responses never include sensitive data (passwords, MFA secrets
 *    are only returned during setup, never on login).
 * 
 * THREAT MODEL:
 * - Brute-force login: Mitigated by BCrypt (slow hashing) + short JWT expiry
 *   In production: add rate limiting (e.g., Spring Cloud Gateway / Bucket4j)
 * - Credential stuffing: Mitigated by strong password policy (@Pattern validation)
 * - Account enumeration: Generic "Invalid credentials" error message
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    /**
     * POST /api/auth/register
     * 
     * Register a new user account.
     * Input validation prevents XSS and enforces password strength.
     * Password is BCrypt-hashed before storage.
     * 
     * Example:
     * POST /api/auth/register
     * {
     *   "username": "john_doe",
     *   "password": "SecureP@ss1",
     *   "email": "john@example.com"
     * }
     */
    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        AuthResponse response = authService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    /**
     * POST /api/auth/login
     * 
     * Authenticate and receive a JWT token.
     * If MFA is enabled, include the "mfaCode" field.
     * 
     * Example (without MFA):
     * POST /api/auth/login
     * {
     *   "username": "john_doe",
     *   "password": "SecureP@ss1"
     * }
     * 
     * Example (with MFA):
     * POST /api/auth/login
     * {
     *   "username": "john_doe",
     *   "password": "SecureP@ss1",
     *   "mfaCode": "123456"
     * }
     */
    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        AuthResponse response = authService.login(request);

        if (response.isMfaRequired()) {
            // MFA required but no code provided — return 401 with mfaRequired flag
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(response);
        }

        return ResponseEntity.ok(response);
    }

    /**
     * POST /api/auth/mfa/setup
     * 
     * Set up MFA for the authenticated user.
     * Returns a TOTP secret and QR code URI for authenticator app.
     * Requires a valid JWT token in the Authorization header.
     * 
     * Example:
     * POST /api/auth/mfa/setup
     * Authorization: Bearer eyJhbGciOiJIUzUxMiJ9...
     */
    @PostMapping("/mfa/setup")
    public ResponseEntity<MfaSetupResponse> setupMfa(Authentication authentication) {
        MfaSetupResponse response = authService.setupMfa(authentication.getName());
        return ResponseEntity.ok(response);
    }

    /**
     * POST /api/auth/mfa/verify
     * 
     * Verify MFA setup by providing a TOTP code.
     * MFA is only enabled after successful verification.
     * 
     * Example:
     * POST /api/auth/mfa/verify
     * Authorization: Bearer eyJhbGciOiJIUzUxMiJ9...
     * { "code": "123456" }
     */
    @PostMapping("/mfa/verify")
    public ResponseEntity<Map<String, Object>> verifyMfa(
            Authentication authentication,
            @RequestBody Map<String, String> request) {
        String code = request.get("code");

        if (code == null || code.isEmpty()) {
            return ResponseEntity.badRequest().body(
                    Map.of("error", "TOTP code is required"));
        }

        boolean verified = authService.verifyAndEnableMfa(authentication.getName(), code);

        if (verified) {
            return ResponseEntity.ok(Map.of(
                    "message", "MFA has been successfully enabled for your account",
                    "mfaEnabled", true
            ));
        } else {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(
                    Map.of("error", "Invalid TOTP code. Please try again."));
        }
    }
}
