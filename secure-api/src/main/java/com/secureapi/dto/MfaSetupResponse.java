package com.secureapi.dto;

/**
 * MFA setup response containing the TOTP secret and QR code URI.
 * The user scans the QR code with an authenticator app (e.g., Google Authenticator).
 */
public class MfaSetupResponse {

    private String secret;
    private String qrCodeUri;
    private String message;

    public MfaSetupResponse() {}

    public MfaSetupResponse(String secret, String qrCodeUri) {
        this.secret = secret;
        this.qrCodeUri = qrCodeUri;
        this.message = "Scan the QR code with your authenticator app, then verify with a code.";
    }

    // === Getters & Setters ===

    public String getSecret() { return secret; }
    public void setSecret(String secret) { this.secret = secret; }

    public String getQrCodeUri() { return qrCodeUri; }
    public void setQrCodeUri(String qrCodeUri) { this.qrCodeUri = qrCodeUri; }

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }
}
