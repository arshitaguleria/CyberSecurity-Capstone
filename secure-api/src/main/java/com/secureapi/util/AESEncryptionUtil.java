package com.secureapi.util;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;

/**
 * AES-256-GCM Encryption Utility — Authenticated Encryption
 * 
 * SECURITY DECISIONS:
 * 
 * 1. Algorithm: AES-256-GCM (Galois/Counter Mode)
 *    - AES-256 provides 256-bit key strength (quantum-resistant for now)
 *    - GCM mode provides BOTH encryption AND authentication (AEAD)
 *    - GCM detects tampering with the ciphertext (integrity guarantee)
 *    - Preferred over CBC mode which requires separate HMAC for integrity
 * 
 * 2. IV (Initialization Vector): 12 bytes, randomly generated per encryption
 *    - Each encrypt() call uses a UNIQUE random IV
 *    - IV is prepended to ciphertext (it's not secret, just must be unique)
 *    - NEVER reuse an IV with the same key — this would be catastrophic for GCM
 * 
 * 3. Key Derivation: PBKDF2-HMAC-SHA256 with 310,000 iterations
 *    - Derives a 256-bit key from the configured password/secret
 *    - 310,000 iterations follow OWASP 2023 recommendations
 *    - Salt is hardcoded for deterministic key derivation (same secret → same key)
 *      In production, use a random salt and store it alongside the ciphertext
 * 
 * 4. Authentication Tag: 128-bit (maximum for GCM)
 *    - Appended to ciphertext automatically by GCM mode
 *    - Verified during decryption — tampered ciphertext will be rejected
 * 
 * 5. Thread Safety: No shared mutable state. SecureRandom and Cipher
 *    instances are created per-call.
 * 
 * THREAT MODEL:
 * - Known-plaintext attacks: AES-256 is resistant
 * - Ciphertext tampering: GCM authentication tag detects modifications
 * - IV reuse: Mitigated by SecureRandom generation per call
 * - Side-channel attacks: Java's AES implementation is timing-constant
 */
@Component
public class AESEncryptionUtil {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH = 12;     // 96 bits — recommended for GCM
    private static final int GCM_TAG_LENGTH = 128;    // 128-bit authentication tag
    private static final int KEY_LENGTH = 256;         // AES-256
    private static final int PBKDF2_ITERATIONS = 310_000; // OWASP 2023 recommendation

    private final SecretKey secretKey;

    public AESEncryptionUtil(@Value("${app.aes.secret}") String aesSecret) {
        this.secretKey = deriveKey(aesSecret);
    }

    /**
     * Encrypt plaintext using AES-256-GCM.
     * 
     * Output format: Base64(IV || Ciphertext || AuthTag)
     * The IV is prepended to enable decryption without separate IV storage.
     * 
     * @param plaintext The data to encrypt
     * @return Base64-encoded ciphertext with prepended IV
     */
    public String encrypt(String plaintext) throws Exception {
        // Generate a unique random IV for this encryption
        byte[] iv = new byte[GCM_IV_LENGTH];
        new SecureRandom().nextBytes(iv);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, gcmSpec);

        byte[] ciphertext = cipher.doFinal(plaintext.getBytes("UTF-8"));

        // Prepend IV to ciphertext: [IV (12 bytes) | Ciphertext | AuthTag]
        ByteBuffer byteBuffer = ByteBuffer.allocate(iv.length + ciphertext.length);
        byteBuffer.put(iv);
        byteBuffer.put(ciphertext);

        return Base64.getEncoder().encodeToString(byteBuffer.array());
    }

    /**
     * Decrypt ciphertext using AES-256-GCM.
     * 
     * Extracts the IV from the first 12 bytes of the decoded input.
     * The GCM authentication tag is verified automatically — if the
     * ciphertext has been tampered with, an AEADBadTagException is thrown.
     * 
     * @param encryptedData Base64-encoded ciphertext with prepended IV
     * @return The original plaintext
     */
    public String decrypt(String encryptedData) throws Exception {
        byte[] decoded = Base64.getDecoder().decode(encryptedData);

        // Extract IV from the first 12 bytes
        ByteBuffer byteBuffer = ByteBuffer.wrap(decoded);
        byte[] iv = new byte[GCM_IV_LENGTH];
        byteBuffer.get(iv);

        // Extract ciphertext (remaining bytes)
        byte[] ciphertext = new byte[byteBuffer.remaining()];
        byteBuffer.get(ciphertext);

        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec);

        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext, "UTF-8");
    }

    /**
     * Derive a 256-bit AES key from a password using PBKDF2.
     * 
     * PBKDF2 with 310,000 iterations makes brute-force key recovery
     * computationally infeasible, even if the password is compromised.
     */
    private SecretKey deriveKey(String password) {
        try {
            // Salt for key derivation — in production, use a random salt
            byte[] salt = "SecureAPISalt2024".getBytes();

            KeySpec spec = new PBEKeySpec(
                    password.toCharArray(),
                    salt,
                    PBKDF2_ITERATIONS,
                    KEY_LENGTH
            );

            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] keyBytes = factory.generateSecret(spec).getEncoded();
            return new SecretKeySpec(keyBytes, "AES");
        } catch (Exception e) {
            throw new RuntimeException("Failed to derive AES key", e);
        }
    }
}
