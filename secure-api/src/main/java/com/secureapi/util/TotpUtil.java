package com.secureapi.util;

import dev.samstevens.totp.code.*;
import dev.samstevens.totp.exceptions.QrGenerationException;
import dev.samstevens.totp.qr.QrData;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import dev.samstevens.totp.secret.SecretGenerator;
import dev.samstevens.totp.time.SystemTimeProvider;
import dev.samstevens.totp.time.TimeProvider;
import org.springframework.stereotype.Component;

/**
 * TOTP (Time-Based One-Time Password) Utility — Multi-Factor Authentication
 * 
 * Implements RFC 6238 (TOTP) for optional second-factor authentication.
 * Compatible with Google Authenticator, Authy, Microsoft Authenticator, etc.
 * 
 * SECURITY DECISIONS:
 * 
 * 1. Algorithm: HMAC-SHA1 (standard for TOTP, compatible with all authenticator apps)
 *    While SHA-1 has collision weaknesses, HMAC-SHA1 remains secure for TOTP.
 * 
 * 2. Code Length: 6 digits (standard)
 *    Provides 1-in-1,000,000 chance of guessing correctly.
 * 
 * 3. Time Window: 30 seconds (standard)
 *    Codes are valid for 30 seconds, with ±1 period tolerance
 *    to account for clock drift between server and authenticator app.
 * 
 * 4. Secret Key: 32 characters, Base32-encoded
 *    Generated using a cryptographically secure random generator.
 *    Stored in the User entity (should be encrypted at rest in production).
 * 
 * WHY TOTP FOR MFA?
 * - SMS-based MFA is vulnerable to SIM swapping attacks
 * - TOTP secrets are stored locally on the user's device
 * - No network dependency for code generation
 * - Widely supported by authenticator apps
 */
@Component
public class TotpUtil {

    private final SecretGenerator secretGenerator;
    private final CodeVerifier codeVerifier;

    public TotpUtil() {
        this.secretGenerator = new DefaultSecretGenerator(32);

        TimeProvider timeProvider = new SystemTimeProvider();
        CodeGenerator codeGenerator = new DefaultCodeGenerator(HashingAlgorithm.SHA1, 6);
        this.codeVerifier = new DefaultCodeVerifier(codeGenerator, timeProvider);

        // Allow ±1 time period (30 seconds) for clock drift tolerance
        ((DefaultCodeVerifier) this.codeVerifier).setAllowedTimePeriodDiscrepancy(1);
    }

    /**
     * Generate a new TOTP secret key for MFA setup.
     * This secret should be stored securely in the user's profile.
     * 
     * @return Base32-encoded secret key
     */
    public String generateSecret() {
        return secretGenerator.generate();
    }

    /**
     * Generate the otpauth:// URI for QR code scanning.
     * 
     * Format: otpauth://totp/SecureAPI:{username}?secret={secret}&issuer=SecureAPI
     * 
     * The user scans this QR code with their authenticator app,
     * which registers the account and starts generating TOTP codes.
     * 
     * @param username The user's account name
     * @param secret The TOTP secret key
     * @return otpauth:// URI string
     */
    public String generateQrCodeUri(String username, String secret) {
        QrData data = new QrData.Builder()
                .label("SecureAPI:" + username)
                .secret(secret)
                .issuer("SecureAPI")
                .algorithm(HashingAlgorithm.SHA1)
                .digits(6)
                .period(30)
                .build();
        return data.getUri();
    }

    /**
     * Verify a TOTP code against the stored secret.
     * 
     * The verification includes ±1 time period tolerance (±30 seconds)
     * to handle minor clock differences between the server and the
     * user's authenticator app.
     * 
     * @param code The 6-digit TOTP code entered by the user
     * @param secret The stored TOTP secret for this user
     * @return true if the code is valid for the current or adjacent time period
     */
    public boolean verifyCode(String code, String secret) {
        return codeVerifier.isValidCode(secret, code);
    }
}
