package com.secureapi.service;

import com.secureapi.util.AESEncryptionUtil;
import com.secureapi.util.HashUtil;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

/**
 * Secure Data Service — Demonstrates Cryptographic Operations
 * 
 * This service exposes AES-256-GCM encryption/decryption and SHA-256
 * hashing capabilities through a clean service layer.
 * 
 * In a production system, this would be used to:
 * - Encrypt PII (Personally Identifiable Information) before storage
 * - Hash sensitive identifiers for lookup without exposing the original
 * - Verify data integrity using checksums
 */
@Service
public class SecureDataService {

    private final AESEncryptionUtil aesEncryptionUtil;
    private final HashUtil hashUtil;

    public SecureDataService(AESEncryptionUtil aesEncryptionUtil, HashUtil hashUtil) {
        this.aesEncryptionUtil = aesEncryptionUtil;
        this.hashUtil = hashUtil;
    }

    /**
     * Encrypt data using AES-256-GCM.
     * Returns the Base64-encoded ciphertext with prepended IV.
     */
    public Map<String, String> encryptData(String plaintext) throws Exception {
        String encrypted = aesEncryptionUtil.encrypt(plaintext);
        Map<String, String> result = new HashMap<>();
        result.put("algorithm", "AES-256-GCM");
        result.put("encrypted", encrypted);
        result.put("note", "Ciphertext includes 12-byte IV prefix and 128-bit auth tag");
        return result;
    }

    /**
     * Decrypt data using AES-256-GCM.
     * Expects Base64-encoded ciphertext with prepended IV.
     * Verifies authentication tag to detect tampering.
     */
    public Map<String, String> decryptData(String encryptedData) throws Exception {
        String decrypted = aesEncryptionUtil.decrypt(encryptedData);
        Map<String, String> result = new HashMap<>();
        result.put("algorithm", "AES-256-GCM");
        result.put("decrypted", decrypted);
        result.put("integrity", "Verified (GCM auth tag valid)");
        return result;
    }

    /**
     * Hash data using SHA-256.
     * Returns the hex-encoded 64-character hash.
     */
    public Map<String, String> hashData(String data) {
        String hashed = hashUtil.hash(data);
        Map<String, String> result = new HashMap<>();
        result.put("algorithm", "SHA-256");
        result.put("hash", hashed);
        result.put("length", hashed.length() + " characters (256 bits)");
        result.put("note", "SHA-256 is one-way — the original data cannot be recovered from the hash");
        return result;
    }

    /**
     * Verify data integrity by comparing with a known hash.
     * Uses constant-time comparison to prevent timing attacks.
     */
    public Map<String, Object> verifyHash(String data, String expectedHash) {
        boolean matches = hashUtil.verify(data, expectedHash);
        Map<String, Object> result = new HashMap<>();
        result.put("algorithm", "SHA-256");
        result.put("matches", matches);
        result.put("comparison", "Constant-time (timing-attack resistant)");
        return result;
    }
}
