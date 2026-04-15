package com.secureapi.util;

import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * SHA-256 Hashing Utility — One-Way Cryptographic Hash
 * 
 * SECURITY DECISIONS:
 * 
 * 1. Algorithm: SHA-256 produces a 256-bit (32-byte) hash.
 *    It is collision-resistant and pre-image resistant.
 *    NOTE: SHA-256 is for data integrity, NOT for password hashing.
 *    Passwords use BCrypt (see SecurityConfig).
 * 
 * 2. Use Cases:
 *    - Data integrity verification (checksums)
 *    - Digital signature creation
 *    - Fingerprinting sensitive data
 *    - API request signing
 * 
 * 3. Constant-Time Comparison: The verify() method uses MessageDigest.isEqual()
 *    which performs constant-time comparison, preventing timing attacks.
 *    A naive equals() comparison leaks information about which byte position
 *    differs, enabling character-by-character brute-force attacks.
 * 
 * WHY NOT SHA-256 FOR PASSWORDS?
 * SHA-256 is fast (~10 million hashes/second), making it vulnerable
 * to brute-force attacks on passwords. BCrypt is deliberately slow
 * (~5 hashes/second at cost 12), making brute-force infeasible.
 */
@Component
public class HashUtil {

    private static final String ALGORITHM = "SHA-256";

    /**
     * Compute SHA-256 hash of the input string.
     * 
     * @param input The data to hash
     * @return Hex-encoded hash string (64 characters)
     */
    public String hash(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance(ALGORITHM);
            byte[] hashBytes = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(hashBytes);
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is guaranteed to be available in all Java implementations
            throw new RuntimeException("SHA-256 algorithm not available", e);
        }
    }

    /**
     * Verify if input matches a previously computed hash.
     * 
     * SECURITY: Uses constant-time comparison to prevent timing attacks.
     * A timing attack could determine how many characters of the hash
     * match, enabling iterative brute-force.
     * 
     * @param input The original data
     * @param expectedHash The hash to verify against
     * @return true if the hash matches
     */
    public boolean verify(String input, String expectedHash) {
        String computedHash = hash(input);
        // Constant-time comparison — prevents timing side-channel attacks
        return MessageDigest.isEqual(
                computedHash.getBytes(StandardCharsets.UTF_8),
                expectedHash.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Convert byte array to lowercase hexadecimal string.
     */
    private String bytesToHex(byte[] bytes) {
        StringBuilder hexString = new StringBuilder();
        for (byte b : bytes) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) {
                hexString.append('0');
            }
            hexString.append(hex);
        }
        return hexString.toString();
    }
}
