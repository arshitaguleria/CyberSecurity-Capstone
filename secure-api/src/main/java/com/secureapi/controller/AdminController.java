package com.secureapi.controller;

import com.secureapi.model.Role;
import com.secureapi.model.User;
import com.secureapi.repository.UserRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Admin Controller — ADMIN-Only Endpoints
 * 
 * SECURITY DECISIONS:
 * 
 * 1. URL-Level Security: /api/admin/** requires ROLE_ADMIN (see SecurityConfig)
 * 
 * 2. Method-Level Security: @PreAuthorize("hasRole('ADMIN')") provides
 *    an additional layer of defense (Defense in Depth).
 *    Even if the URL-level check is misconfigured, the method-level
 *    check will still block unauthorized access.
 * 
 * 3. Data Sanitization: User list response excludes sensitive fields
 *    (password hash, MFA secret) to prevent data leakage.
 * 
 * THREAT MODEL:
 * - Privilege Escalation: Both URL and method-level RBAC checks
 * - Horizontal Access: Users cannot modify other users' roles
 *   unless they have ADMIN privileges
 * - Self-Privilege Escalation: Admin cannot demote themselves
 *   (commented out — can be added as a business rule)
 */
@RestController
@RequestMapping("/api/admin")
public class AdminController {

    private final UserRepository userRepository;

    public AdminController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    /**
     * GET /api/admin/users
     * 
     * List all registered users (ADMIN only).
     * Sensitive fields (password, MFA secret) are excluded from the response.
     * 
     * Example:
     * GET /api/admin/users
     * Authorization: Bearer eyJhbGciOiJIUzUxMiJ9... (admin token)
     */
    @GetMapping("/users")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<List<Map<String, Object>>> listUsers() {
        List<Map<String, Object>> users = userRepository.findAll().stream()
                .map(this::sanitizeUser)
                .collect(Collectors.toList());
        return ResponseEntity.ok(users);
    }

    /**
     * PUT /api/admin/users/{id}/role
     * 
     * Change a user's role (ADMIN only).
     * 
     * Example:
     * PUT /api/admin/users/2/role
     * Authorization: Bearer eyJhbGciOiJIUzUxMiJ9... (admin token)
     * { "role": "ROLE_ADMIN" }
     */
    @PutMapping("/users/{id}/role")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, Object>> changeUserRole(
            @PathVariable Long id,
            @RequestBody Map<String, String> request) {

        String roleStr = request.get("role");
        if (roleStr == null) {
            return ResponseEntity.badRequest().body(
                    Map.of("error", "Role is required. Use ROLE_USER or ROLE_ADMIN"));
        }

        Role newRole;
        try {
            newRole = Role.valueOf(roleStr);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(
                    Map.of("error", "Invalid role. Use ROLE_USER or ROLE_ADMIN"));
        }

        User user = userRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("User not found with ID: " + id));

        user.setRole(newRole);
        userRepository.save(user);

        return ResponseEntity.ok(Map.of(
                "message", "Role updated successfully",
                "userId", user.getId(),
                "username", user.getUsername(),
                "newRole", newRole.name()
        ));
    }

    /**
     * GET /api/admin/dashboard
     * 
     * Admin dashboard with system statistics.
     */
    @GetMapping("/dashboard")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<Map<String, Object>> dashboard() {
        long totalUsers = userRepository.count();
        long adminCount = userRepository.findAll().stream()
                .filter(u -> u.getRole() == Role.ROLE_ADMIN)
                .count();
        long mfaEnabledCount = userRepository.findAll().stream()
                .filter(User::isMfaEnabled)
                .count();

        return ResponseEntity.ok(Map.of(
                "totalUsers", totalUsers,
                "adminUsers", adminCount,
                "regularUsers", totalUsers - adminCount,
                "mfaEnabledUsers", mfaEnabledCount,
                "securityNote", "All passwords are BCrypt hashed. " +
                        totalUsers + " users protected."
        ));
    }

    /**
     * Sanitize user data for API response — remove sensitive fields.
     * 
     * SECURITY: Never expose password hashes or MFA secrets in API responses.
     */
    private Map<String, Object> sanitizeUser(User user) {
        return Map.of(
                "id", user.getId(),
                "username", user.getUsername(),
                "email", user.getEmail(),
                "role", user.getRole().name(),
                "mfaEnabled", user.isMfaEnabled()
        );
    }
}
