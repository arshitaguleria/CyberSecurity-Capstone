package com.secureapi.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Request DTO for encryption/decryption/hashing operations.
 * 
 * SECURITY: Input is validated and size-limited to prevent
 * denial-of-service through excessively large payloads.
 */
public class SecureDataRequest {

    @NotBlank(message = "Data is required")
    @Size(max = 10000, message = "Data must not exceed 10,000 characters")
    private String data;

    // === Getters & Setters ===

    public String getData() { return data; }
    public void setData(String data) { this.data = data; }
}
