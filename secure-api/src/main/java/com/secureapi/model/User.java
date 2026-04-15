package com.secureapi.model;

import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * SECURITY DECISIONS:
 * 
 * 1. Password Storage: Passwords are NEVER stored in plaintext.
 *    BCrypt hashing is applied before persistence (in AuthService).
 *    BCrypt uses a per-hash random salt, making rainbow table attacks infeasible.
 * 
 * 2. MFA Secret: The TOTP secret is stored for MFA verification.
 *    In production, this should be encrypted at rest using AES.
 * 
 * 3. Column Constraints: Username uniqueness is enforced at the DB level
 *    to prevent duplicate registration race conditions.
 * 
 * 4. JPA/Hibernate: Uses parameterized queries internally,
 *    preventing SQL injection by design.
 */
@Entity
@Table(name = "users")
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotBlank(message = "Username is required")
    @Size(min = 3, max = 50, message = "Username must be 3-50 characters")
    @Column(unique = true, nullable = false, length = 50)
    private String username;

    @NotBlank(message = "Password is required")
    @Column(nullable = false)
    private String password; // BCrypt hashed — NEVER store plaintext

    @NotBlank(message = "Email is required")
    @Column(unique = true, nullable = false, length = 100)
    private String email;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Role role = Role.ROLE_USER;

    /**
     * MFA Enabled Flag — when true, login requires a valid TOTP code
     * in addition to username/password (two-factor authentication).
     */
    private boolean mfaEnabled = false;

    /**
     * TOTP Secret Key — used for generating time-based one-time passwords.
     * Generated during MFA setup and stored for subsequent verification.
     */
    private String mfaSecret;

    // === Constructors ===

    public User() {}

    public User(String username, String password, String email, Role role) {
        this.username = username;
        this.password = password;
        this.email = email;
        this.role = role;
    }

    // === Getters & Setters ===

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public String getUsername() { return username; }
    public void setUsername(String username) { this.username = username; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public Role getRole() { return role; }
    public void setRole(Role role) { this.role = role; }

    public boolean isMfaEnabled() { return mfaEnabled; }
    public void setMfaEnabled(boolean mfaEnabled) { this.mfaEnabled = mfaEnabled; }

    public String getMfaSecret() { return mfaSecret; }
    public void setMfaSecret(String mfaSecret) { this.mfaSecret = mfaSecret; }
}
