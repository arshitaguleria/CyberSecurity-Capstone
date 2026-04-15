package com.secureapi.dto;

/**
 * Authentication response containing the JWT token.
 * 
 * SECURITY NOTE: We never include sensitive data (password hash, MFA secret)
 * in API responses. Only the minimum necessary information is returned.
 */
public class AuthResponse {

    private String token;
    private String tokenType = "Bearer";
    private String username;
    private String role;
    private boolean mfaEnabled;
    private boolean mfaRequired;
    private String message;

    public AuthResponse() {}

    public AuthResponse(String token, String username, String role, boolean mfaEnabled) {
        this.token = token;
        this.username = username;
        this.role = role;
        this.mfaEnabled = mfaEnabled;
        this.mfaRequired = false;
    }

    /**
     * Factory method for MFA-required response (no token issued yet).
     */
    public static AuthResponse mfaRequired(String username) {
        AuthResponse response = new AuthResponse();
        response.setUsername(username);
        response.setMfaRequired(true);
        response.setMessage("MFA verification required. Please provide your TOTP code.");
        return response;
    }

    // === Getters & Setters ===

    public String getToken() { return token; }
    public void setToken(String token) { this.token = token; }

    public String getTokenType() { return tokenType; }
    public void setTokenType(String tokenType) { this.tokenType = tokenType; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getRole() { return role; }
    public void setRole(String role) { this.role = role; }

    public boolean isMfaEnabled() { return mfaEnabled; }
    public void setMfaEnabled(boolean mfaEnabled) { this.mfaEnabled = mfaEnabled; }

    public boolean isMfaRequired() { return mfaRequired; }
    public void setMfaRequired(boolean mfaRequired) { this.mfaRequired = mfaRequired; }

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
}
