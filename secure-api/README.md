# 🔐 SecureAPI — Production-Grade Java Security Application

A comprehensive **Java + Spring Boot** security application demonstrating enterprise-grade authentication, encryption, and API security patterns.

## 🏗️ Architecture

```
src/main/java/com/secureapi/
├── SecureApiApplication.java       # Spring Boot entry point
├── config/
│   ├── SecurityConfig.java         # Spring Security filter chain + headers
│   ├── CorsConfig.java             # Cross-origin resource sharing
│   └── GlobalExceptionHandler.java # Centralized error handling
├── controller/
│   ├── AuthController.java         # Login, Register, MFA endpoints
│   ├── SecureDataController.java   # Encrypt, Decrypt, Hash endpoints
│   └── AdminController.java        # Admin-only user management
├── dto/
│   ├── LoginRequest.java           # Input-validated login DTO
│   ├── RegisterRequest.java        # Input-validated registration DTO
│   ├── AuthResponse.java           # JWT token response
│   ├── MfaSetupResponse.java       # MFA QR code response
│   └── SecureDataRequest.java      # Encryption/hashing request
├── model/
│   ├── User.java                   # JPA entity with BCrypt password
│   └── Role.java                   # RBAC role enum
├── repository/
│   └── UserRepository.java         # Spring Data JPA (SQL-injection safe)
├── security/
│   ├── JwtTokenProvider.java       # JWT generation & validation (HS512)
│   ├── JwtAuthenticationFilter.java# Per-request JWT extraction & auth
│   └── CustomUserDetailsService.java# Bridge User entity → Spring Security
├── service/
│   ├── AuthService.java            # Authentication business logic
│   └── SecureDataService.java      # Encryption service layer
└── util/
    ├── AESEncryptionUtil.java      # AES-256-GCM with PBKDF2 key derivation
    ├── HashUtil.java               # SHA-256 with constant-time comparison
    └── TotpUtil.java               # TOTP MFA (Google Authenticator compatible)
```

## 🔒 Security Features

| Feature | Implementation | Standard |
|---------|---------------|----------|
| Password Hashing | BCrypt (cost 12) | OWASP |
| JWT Authentication | HMAC-SHA512, 15-min expiry | RFC 7519 |
| Data Encryption | AES-256-GCM | NIST SP 800-38D |
| Key Derivation | PBKDF2-HMAC-SHA256 (310K iterations) | NIST SP 800-132 |
| Multi-Factor Auth | TOTP (30s, 6 digits) | RFC 6238 |
| RBAC | URL + Method-level checks | Defense in Depth |
| Input Validation | Jakarta Bean Validation | OWASP |
| XSS Prevention | Input regex + CSP headers | OWASP |
| SQL Injection | JPA parameterized queries | OWASP A03:2021 |
| Security Headers | HSTS, X-Frame, CSP, nosniff | OWASP |

## 🚀 Quick Start

### Prerequisites
- Java 21+ installed (Java 25 recommended)
- No Maven installation needed (Maven Wrapper included)

### Run the Application
```bash
cd d:\java\secure-api

# Windows
.\mvnw.cmd spring-boot:run

# Linux/Mac
./mvnw spring-boot:run
```

The API will start on `http://localhost:8080`

### Run Tests
```bash
.\mvnw.cmd test
```

### Pre-Configured Test Users

| Username | Password | Role | MFA |
|----------|----------|------|-----|
| admin | Admin@123 | ADMIN | No |
| testuser | User@1234 | USER | No |

## 📡 API Endpoints

### Authentication (Public)

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/register` | Register new user |
| POST | `/api/auth/login` | Login, get JWT |
| POST | `/api/auth/mfa/setup` | Setup MFA (auth required) |
| POST | `/api/auth/mfa/verify` | Verify & enable MFA (auth required) |

### Secure Data (Authenticated)

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/data/encrypt` | AES-256-GCM encrypt |
| POST | `/api/data/decrypt` | AES-256-GCM decrypt |
| POST | `/api/data/hash` | SHA-256 hash |
| GET | `/api/data/profile` | Get user profile |

### Admin (ADMIN role only)

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/admin/users` | List all users |
| PUT | `/api/admin/users/{id}/role` | Change user role |
| GET | `/api/admin/dashboard` | System statistics |

## 🧪 cURL Examples (Postman-Compatible)

### 1. Register a New User
```bash
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "john_doe",
    "password": "SecureP@ss1",
    "email": "john@example.com"
  }'
```

**Response:**
```json
{
  "token": "eyJhbGciOiJIUzUxMiJ9...",
  "tokenType": "Bearer",
  "username": "john_doe",
  "role": "ROLE_USER",
  "mfaEnabled": false
}
```

### 2. Login
```bash
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "john_doe",
    "password": "SecureP@ss1"
  }'
```

### 3. Access Protected Endpoint (with JWT)
```bash
# Replace <TOKEN> with the JWT from login response
curl -X GET http://localhost:8080/api/data/profile \
  -H "Authorization: Bearer <TOKEN>"
```

### 4. Encrypt Data
```bash
curl -X POST http://localhost:8080/api/data/encrypt \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <TOKEN>" \
  -d '{"data": "My secret credit card: 4111-1111-1111-1111"}'
```

### 5. Decrypt Data
```bash
curl -X POST http://localhost:8080/api/data/decrypt \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <TOKEN>" \
  -d '{"data": "<BASE64_CIPHERTEXT_FROM_ENCRYPT>"}'
```

### 6. Hash Data (SHA-256)
```bash
curl -X POST http://localhost:8080/api/data/hash \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <TOKEN>" \
  -d '{"data": "Data to fingerprint"}'
```

### 7. Admin: List Users
```bash
# Login as admin first, then use admin token
curl -X GET http://localhost:8080/api/admin/users \
  -H "Authorization: Bearer <ADMIN_TOKEN>"
```

### 8. Admin: Change User Role
```bash
curl -X PUT http://localhost:8080/api/admin/users/2/role \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <ADMIN_TOKEN>" \
  -d '{"role": "ROLE_ADMIN"}'
```

### 9. Setup MFA
```bash
curl -X POST http://localhost:8080/api/auth/mfa/setup \
  -H "Authorization: Bearer <TOKEN>"
```

### 10. Verify MFA
```bash
curl -X POST http://localhost:8080/api/auth/mfa/verify \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <TOKEN>" \
  -d '{"code": "123456"}'
```

### 11. Login with MFA
```bash
curl -X POST http://localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "john_doe",
    "password": "SecureP@ss1",
    "mfaCode": "123456"
  }'
```

### 12. Test XSS Prevention (Should Return 400)
```bash
curl -X POST http://localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "<script>alert(1)</script>",
    "password": "SecureP@ss1",
    "email": "xss@test.com"
  }'
```

## 🛡️ Threat Model

```
┌─────────────────────────────────────────────────────────┐
│                    THREAT MODEL                          │
├──────────────────┬──────────────────────────────────────┤
│ THREAT           │ MITIGATION                           │
├──────────────────┼──────────────────────────────────────┤
│ Credential Theft │ BCrypt (cost 12) + optional TOTP MFA │
│ Token Forgery    │ HS512 JWT with 512-bit secret key    │
│ Token Replay     │ 15-minute expiry + HTTPS (HSTS)      │
│ Data Exposure    │ AES-256-GCM encryption at rest       │
│ SQL Injection    │ JPA parameterized queries (never raw)│
│ XSS Attack       │ Input validation + CSP + X-XSS header│
│ CSRF Attack      │ Disabled (stateless JWT, no cookies) │
│ Clickjacking     │ X-Frame-Options: DENY                │
│ MIME Sniffing     │ X-Content-Type-Options: nosniff      │
│ Man-in-the-Middle│ HSTS header (forces HTTPS)           │
│ Privilege Escal. │ RBAC (URL + method @PreAuthorize)    │
│ Brute Force      │ BCrypt slow hashing + short expiry   │
│ Info Leakage     │ Generic error messages, no traces    │
│ Timing Attacks   │ Constant-time hash comparison        │
│ IV Reuse (AES)   │ SecureRandom IV per encryption       │
└──────────────────┴──────────────────────────────────────┘
```

## 📁 H2 Database Console

Access the H2 databaser console at: `http://localhost:8080/h2-console`

- **JDBC URL**: `jdbc:h2:mem:securedb`
- **Username**: `sa`
- **Password**: (empty)

> ⚠️ Disable H2 console in production!

## 🔧 Production Checklist

- [ ] Replace H2 with PostgreSQL/MySQL
- [ ] Move secrets to environment variables or Vault
- [ ] Enable HTTPS with valid SSL certificate
- [ ] Add rate limiting (Bucket4j / Spring Cloud Gateway)
- [ ] Implement refresh tokens for longer sessions
- [ ] Enable CSRF if using cookie-based auth
- [ ] Add audit logging for security events
- [ ] Configure log rotation and monitoring
- [ ] Encrypt MFA secrets at rest using AES
- [ ] Set up database connection pooling (HikariCP)

## 📝 License

This project is for educational and demonstration purposes.
