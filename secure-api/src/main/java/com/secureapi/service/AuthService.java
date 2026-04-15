package com.secureapi.service;

import com.secureapi.dto.*;
import com.secureapi.model.Role;
import com.secureapi.model.User;
import com.secureapi.repository.UserRepository;
import com.secureapi.security.JwtTokenProvider;
import com.secureapi.util.TotpUtil;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Authentication Service — Core Business Logic for Auth Operations
 * 
 * SECURITY DECISIONS:
 * 
 * 1. Registration:
 *    - Duplicate username/email checks prevent account takeover
 *    - Password is BCrypt-hashed BEFORE persistence (never stored as plaintext)
 *    - Default role is ROLE_USER (principle of least privilege)
 * 
 * 2. Login:
 *    - Uses AuthenticationManager which internally calls BCrypt password verification
 *    - On MFA-enabled accounts, a valid TOTP code is required before issuing JWT
 *    - JWT is only issued after ALL authentication factors pass
 * 
 * 3. MFA Setup:
 *    - TOTP secret is generated using a cryptographically secure random generator
 *    - Secret is stored in the user's profile (should be encrypted at rest)
 *    - MFA is not enabled until the user verifies they can generate valid codes
 * 
 * 4. Error Messages:
 *    - Generic "Invalid credentials" message prevents user enumeration
 *    - Never reveal whether the username or password is wrong
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtTokenProvider jwtTokenProvider;
    private final TotpUtil totpUtil;

    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       AuthenticationManager authenticationManager,
                       JwtTokenProvider jwtTokenProvider,
                       TotpUtil totpUtil) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtTokenProvider = jwtTokenProvider;
        this.totpUtil = totpUtil;
    }

    /**
     * Register a new user account.
     * 
     * Flow: Validate → Check duplicates → Hash password → Save → Generate JWT
     */
    public AuthResponse register(RegisterRequest request) {
        // Check for duplicate username
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new IllegalArgumentException("Username is already taken");
        }

        // Check for duplicate email
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new IllegalArgumentException("Email is already registered");
        }

        // Create user with BCrypt-hashed password
        User user = new User();
        user.setUsername(request.getUsername());
        user.setPassword(passwordEncoder.encode(request.getPassword())); // BCrypt hash
        user.setEmail(request.getEmail());
        user.setRole(Role.ROLE_USER); // Default role — least privilege

        userRepository.save(user);

        // Auto-login after registration
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()
                )
        );

        String token = jwtTokenProvider.generateToken(authentication);
        return new AuthResponse(token, user.getUsername(), user.getRole().name(), false);
    }

    /**
     * Authenticate user and issue JWT token.
     * 
     * If MFA is enabled, the TOTP code is verified before issuing the token.
     * If MFA is enabled but no code is provided, a "MFA required" response is returned.
     */
    public AuthResponse login(LoginRequest request) {
        // Step 1: Verify username/password via AuthenticationManager
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()
                )
        );

        // Step 2: Check if MFA is enabled for this user
        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new BadCredentialsException("Invalid credentials"));

        if (user.isMfaEnabled()) {
            // MFA is enabled — require TOTP code
            if (request.getMfaCode() == null || request.getMfaCode().isEmpty()) {
                // No TOTP code provided — inform client that MFA is required
                return AuthResponse.mfaRequired(user.getUsername());
            }

            // Verify the TOTP code
            if (!totpUtil.verifyCode(request.getMfaCode(), user.getMfaSecret())) {
                throw new BadCredentialsException("Invalid MFA code");
            }
        }

        // Step 3: All authentication factors passed — issue JWT
        String token = jwtTokenProvider.generateToken(authentication);
        return new AuthResponse(token, user.getUsername(), user.getRole().name(), user.isMfaEnabled());
    }

    /**
     * Set up MFA for the authenticated user.
     * 
     * Generates a TOTP secret and returns the QR code URI.
     * The user must verify by entering a valid code before MFA is activated.
     */
    public MfaSetupResponse setupMfa(String username) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        // Generate a new TOTP secret
        String secret = totpUtil.generateSecret();
        user.setMfaSecret(secret);
        userRepository.save(user);

        // Generate QR code URI for authenticator app
        String qrCodeUri = totpUtil.generateQrCodeUri(username, secret);

        return new MfaSetupResponse(secret, qrCodeUri);
    }

    /**
     * Verify MFA setup by validating a TOTP code.
     * 
     * Only after successful verification is MFA enabled on the account.
     * This prevents users from locking themselves out with an incorrectly
     * configured authenticator app.
     */
    public boolean verifyAndEnableMfa(String username, String code) {
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new IllegalArgumentException("User not found"));

        if (user.getMfaSecret() == null) {
            throw new IllegalArgumentException("MFA has not been set up. Call /mfa/setup first.");
        }

        boolean isValid = totpUtil.verifyCode(code, user.getMfaSecret());

        if (isValid) {
            user.setMfaEnabled(true);
            userRepository.save(user);
        }

        return isValid;
    }
}
