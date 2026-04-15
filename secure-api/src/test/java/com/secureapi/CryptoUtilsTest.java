package com.secureapi;

import com.secureapi.util.AESEncryptionUtil;
import com.secureapi.util.HashUtil;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for cryptographic utility classes.
 * 
 * These tests verify:
 * 1. AES-256-GCM encrypt/decrypt roundtrip works correctly
 * 2. Each encryption produces unique ciphertext (unique IV)
 * 3. SHA-256 hashing is deterministic
 * 4. SHA-256 verify() correctly identifies matching/non-matching hashes
 */
@SpringBootTest
public class CryptoUtilsTest {

    @Autowired
    private AESEncryptionUtil aesEncryptionUtil;

    @Autowired
    private HashUtil hashUtil;

    // === AES-256-GCM Tests ===

    @Test
    @DisplayName("AES: Encrypt and decrypt should return original plaintext")
    void testEncryptDecryptRoundtrip() throws Exception {
        String original = "This is a secret message!";
        String encrypted = aesEncryptionUtil.encrypt(original);
        String decrypted = aesEncryptionUtil.decrypt(encrypted);

        assertEquals(original, decrypted);
        assertNotEquals(original, encrypted); // Ciphertext should differ from plaintext
    }

    @Test
    @DisplayName("AES: Each encryption should produce unique ciphertext (unique IV)")
    void testUniqueIVPerEncryption() throws Exception {
        String plaintext = "Same message encrypted twice";
        String encrypted1 = aesEncryptionUtil.encrypt(plaintext);
        String encrypted2 = aesEncryptionUtil.encrypt(plaintext);

        // Same plaintext should produce different ciphertext due to unique IVs
        assertNotEquals(encrypted1, encrypted2);

        // But both should decrypt to the same plaintext
        assertEquals(plaintext, aesEncryptionUtil.decrypt(encrypted1));
        assertEquals(plaintext, aesEncryptionUtil.decrypt(encrypted2));
    }

    @Test
    @DisplayName("AES: Should handle special characters and Unicode")
    void testSpecialCharacters() throws Exception {
        String special = "Hello 世界! Special chars: @#$%^&*()_+{}|:<>?éàü";
        String encrypted = aesEncryptionUtil.encrypt(special);
        String decrypted = aesEncryptionUtil.decrypt(encrypted);

        assertEquals(special, decrypted);
    }

    @Test
    @DisplayName("AES: Should handle empty string")
    void testEmptyString() throws Exception {
        String empty = "";
        String encrypted = aesEncryptionUtil.encrypt(empty);
        String decrypted = aesEncryptionUtil.decrypt(encrypted);

        assertEquals(empty, decrypted);
    }

    @Test
    @DisplayName("AES: Should reject tampered ciphertext (GCM auth tag)")
    void testTamperedCiphertext() {
        assertThrows(Exception.class, () -> {
            String encrypted = aesEncryptionUtil.encrypt("test");
            // Tamper with the ciphertext by modifying a character
            String tampered = encrypted.substring(0, encrypted.length() - 2) + "XX";
            aesEncryptionUtil.decrypt(tampered);
        });
    }

    // === SHA-256 Tests ===

    @Test
    @DisplayName("SHA-256: Hash should be deterministic")
    void testHashDeterministic() {
        String input = "Hello, World!";
        String hash1 = hashUtil.hash(input);
        String hash2 = hashUtil.hash(input);

        assertEquals(hash1, hash2);
    }

    @Test
    @DisplayName("SHA-256: Hash should be 64 hex characters (256 bits)")
    void testHashLength() {
        String hash = hashUtil.hash("test");
        assertEquals(64, hash.length());
        assertTrue(hash.matches("[0-9a-f]{64}"));
    }

    @Test
    @DisplayName("SHA-256: Different inputs should produce different hashes")
    void testDifferentInputsDifferentHashes() {
        String hash1 = hashUtil.hash("input1");
        String hash2 = hashUtil.hash("input2");

        assertNotEquals(hash1, hash2);
    }

    @Test
    @DisplayName("SHA-256: Verify should return true for matching hash")
    void testVerifyMatching() {
        String input = "verify me";
        String hash = hashUtil.hash(input);

        assertTrue(hashUtil.verify(input, hash));
    }

    @Test
    @DisplayName("SHA-256: Verify should return false for non-matching hash")
    void testVerifyNonMatching() {
        String input = "verify me";
        String wrongHash = hashUtil.hash("different input");

        assertFalse(hashUtil.verify(input, wrongHash));
    }

    @Test
    @DisplayName("SHA-256: Known test vector verification")
    void testKnownHashVector() {
        // Known SHA-256 hash of empty string
        String emptyHash = hashUtil.hash("");
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", emptyHash);
    }
}
