-- ============================================================
-- Seed Data: Create default admin user for testing
-- ============================================================
-- SECURITY NOTE: This admin user is for development/testing only.
-- In production, the first admin should be created through a
-- secure provisioning process (CLI tool, environment bootstrap, etc.)
--
-- Password: Admin@123 (BCrypt hashed with cost factor 12)
-- BCrypt hash generated with: new BCryptPasswordEncoder(12).encode("Admin@123")
-- ============================================================

MERGE INTO users (username, password, email, role, mfa_enabled, mfa_secret)
KEY (username)
VALUES (
    'admin',
    '$2a$12$LJ3m4yv1xYMxQ9Z8/jHHjOCN3GKlM.aDxU6QFZY2y9Xz/GLTW5Wa6',
    'admin@secureapi.com',
    'ROLE_ADMIN',
    false,
    null
);

-- A regular test user
-- Password: User@1234
MERGE INTO users (username, password, email, role, mfa_enabled, mfa_secret)
KEY (username)
VALUES (
    'testuser',
    '$2a$12$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi',
    'user@secureapi.com',
    'ROLE_USER',
    false,
    null
);
