package com.secureapi.dto;

import jakarta.validation.constraints.*;

/**
 * SECURITY DECISION: Registration Input Validation
 * 
 * 1. Username: Restricted to alphanumeric + safe special chars to prevent XSS
 * 2. Password: Minimum 8 chars enforced (NIST SP 800-63B recommendation)
 * 3. Email: Validated format to prevent injection in email-based systems
 * 
 * The password complexity is enforced here with @Pattern:
 * - At least one uppercase, one lowercase, one digit, one special character
 * - This follows OWASP password strength guidelines
 */
public class RegisterRequest {

    @NotBlank(message = "Username is required")
    @Size(min = 3, max = 50, message = "Username must be 3-50 characters")
    @Pattern(regexp = "^[a-zA-Z0-9._-]+$",
             message = "Username can only contain letters, numbers, dots, underscores, and hyphens")
    private String username;

    @NotBlank(message = "Password is required")
    @Size(min = 8, max = 128, message = "Password must be 8-128 characters")
    @Pattern(regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[@$!%*?&#^()\\-_=+\\[\\]{}|;:'\",.<>\\/`~])[A-Za-z\\d@$!%*?&#^()\\-_=+\\[\\]{}|;:'\",.<>\\/`~]{8,}$",
             message = "Password must contain at least one uppercase, one lowercase, one digit, and one special character")
    private String password;

    @NotBlank(message = "Email is required")
    @Email(message = "Email must be a valid format")
    @Size(max = 100, message = "Email must not exceed 100 characters")
    private String email;

    // === Getters & Setters ===

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }
}
