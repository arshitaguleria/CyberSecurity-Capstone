package com.secureapi.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * SECURITY DECISION: Input Validation on DTOs
 * 
 * All user inputs are validated BEFORE processing to prevent:
 * - XSS attacks: @Pattern restricts to safe characters only
 * - Buffer overflow: @Size limits input length
 * - Injection: No special characters allowed in username
 * 
 * Validation happens at the controller layer via @Valid annotation,
 * ensuring malicious payloads are rejected before reaching business logic.
 */
public class LoginRequest {

    @NotBlank(message = "Username is required")
    @Size(min = 3, max = 50, message = "Username must be 3-50 characters")
    @Pattern(regexp = "^[a-zA-Z0-9._-]+$",
             message = "Username can only contain letters, numbers, dots, underscores, and hyphens")
    private String username;

    @NotBlank(message = "Password is required")
    @Size(min = 8, max = 128, message = "Password must be 8-128 characters")
    private String password;

    /**
     * Optional TOTP code for MFA-enabled accounts.
     * If the account has MFA enabled and this field is empty,
     * the server will return a 401 with mfaRequired=true.
     */
    private String mfaCode;

    // === Getters & Setters ===

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public String getMfaCode() { return mfaCode; }
    public void setMfaCode(String mfaCode) { this.mfaCode = mfaCode; }
}
