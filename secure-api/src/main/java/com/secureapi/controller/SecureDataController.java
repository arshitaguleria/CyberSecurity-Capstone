package com.secureapi.controller;

import com.secureapi.dto.SecureDataRequest;
import com.secureapi.service.SecureDataService;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Secure Data Controller — Protected Endpoints for Crypto Operations
 * 
 * All endpoints require authentication (valid JWT token).
 * Accessible by both ROLE_USER and ROLE_ADMIN.
 * 
 * SECURITY DECISIONS:
 * 
 * 1. Authentication Required: All endpoints are behind the JWT filter.
 *    Unauthenticated requests receive 401 Unauthorized.
 * 
 * 2. Input Validation: @Valid @RequestBody ensures all inputs are validated
 *    before processing (size limits, non-blank checks).
 * 
 * 3. Error Handling: Crypto exceptions are caught and returned as 400
 *    with safe error messages (never exposing internal crypto details).
 */
@RestController
@RequestMapping("/api/data")
public class SecureDataController {

    private final SecureDataService secureDataService;

    public SecureDataController(SecureDataService secureDataService) {
        this.secureDataService = secureDataService;
    }

    /**
     * POST /api/data/encrypt
     * 
     * Encrypt plaintext data using AES-256-GCM.
     * 
     * Example:
     * POST /api/data/encrypt
     * Authorization: Bearer eyJhbGciOiJIUzUxMiJ9...
     * { "data": "Sensitive information to encrypt" }
     * 
     * Response:
     * {
     *   "algorithm": "AES-256-GCM",
     *   "encrypted": "Base64EncodedCiphertext...",
     *   "note": "Ciphertext includes 12-byte IV prefix and 128-bit auth tag"
     * }
     */
    @PostMapping("/encrypt")
    public ResponseEntity<?> encryptData(@Valid @RequestBody SecureDataRequest request) {
        try {
            Map<String, String> result = secureDataService.encryptData(request.getData());
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(
                    Map.of("error", "Encryption failed", "message", "Invalid input data"));
        }
    }

    /**
     * POST /api/data/decrypt
     * 
     * Decrypt AES-256-GCM encrypted data.
     * The GCM authentication tag is verified to detect tampering.
     * 
     * Example:
     * POST /api/data/decrypt
     * Authorization: Bearer eyJhbGciOiJIUzUxMiJ9...
     * { "data": "Base64EncodedCiphertext..." }
     * 
     * Response:
     * {
     *   "algorithm": "AES-256-GCM",
     *   "decrypted": "Sensitive information to encrypt",
     *   "integrity": "Verified (GCM auth tag valid)"
     * }
     */
    @PostMapping("/decrypt")
    public ResponseEntity<?> decryptData(@Valid @RequestBody SecureDataRequest request) {
        try {
            Map<String, String> result = secureDataService.decryptData(request.getData());
            return ResponseEntity.ok(result);
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(
                    Map.of("error", "Decryption failed",
                           "message", "Invalid ciphertext or data has been tampered with"));
        }
    }

    /**
     * POST /api/data/hash
     * 
     * Compute SHA-256 hash of input data.
     * 
     * Example:
     * POST /api/data/hash
     * Authorization: Bearer eyJhbGciOiJIUzUxMiJ9...
     * { "data": "Data to hash" }
     * 
     * Response:
     * {
     *   "algorithm": "SHA-256",
     *   "hash": "a1b2c3d4e5f6...",
     *   "length": "64 characters (256 bits)"
     * }
     */
    @PostMapping("/hash")
    public ResponseEntity<Map<String, String>> hashData(
            @Valid @RequestBody SecureDataRequest request) {
        Map<String, String> result = secureDataService.hashData(request.getData());
        return ResponseEntity.ok(result);
    }

    /**
     * GET /api/data/profile
     * 
     * Get the authenticated user's profile information.
     * Demonstrates that the JWT token carries user identity.
     * 
     * Example:
     * GET /api/data/profile
     * Authorization: Bearer eyJhbGciOiJIUzUxMiJ9...
     */
    @GetMapping("/profile")
    public ResponseEntity<Map<String, Object>> getProfile(Authentication authentication) {
        Map<String, Object> profile = Map.of(
                "username", authentication.getName(),
                "authorities", authentication.getAuthorities().toString(),
                "authenticated", authentication.isAuthenticated(),
                "message", "This endpoint is protected. You can only see this with a valid JWT."
        );
        return ResponseEntity.ok(profile);
    }
}
