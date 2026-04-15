# Secure Java Spring Boot Application — Implementation Plan

## Goal

Build a production-grade **Secure Java Backend** at `d:\java\secure-api` featuring:
- JWT authentication with login/register endpoints
- Role-Based Access Control (RBAC)
- BCrypt password hashing + optional TOTP-based MFA
- AES-256 encryption/decryption utilities
- SHA-256 hashing utilities
- XSS & SQL Injection protection
- Secured REST APIs with JWT filter chain
- Clean Architecture (Controller → Service → Repository)

## Environment

| Tool | Version |
|------|---------|
| Java | 25.0.2 LTS |
| Build | Maven (via Maven Wrapper — no global install required) |
| Framework | Spring Boot 3.4.x |
| Database | H2 in-memory (zero setup) |

> [!NOTE]
> Since Maven is not installed globally, we will use **Maven Wrapper** (`mvnw.cmd`) bundled with the project. This makes the project fully self-contained.

---

## Proposed Changes

### Project Structure

```
d:\java\secure-api\
├── pom.xml
├── mvnw / mvnw.cmd / .mvn/
├── src/main/java/com/secureapi/
│   ├── SecureApiApplication.java
│   ├── config/
│   │   ├── SecurityConfig.java          # Spring Security filter chain
│   │   └── CorsConfig.java             # CORS configuration
│   ├── controller/
│   │   ├── AuthController.java          # /api/auth/login, /register, /mfa/*
│   │   ├── SecureDataController.java    # /api/data/* (protected)
│   │   └── AdminController.java         # /api/admin/* (ADMIN role only)
│   ├── dto/
│   │   ├── LoginRequest.java
│   │   ├── RegisterRequest.java
│   │   ├── AuthResponse.java
│   │   ├── MfaSetupResponse.java
│   │   └── SecureDataRequest.java
│   ├── model/
│   │   ├── User.java                    # JPA entity with roles
│   │   └── Role.java                    # Enum: USER, ADMIN
│   ├── repository/
│   │   └── UserRepository.java          # Spring Data JPA
│   ├── security/
│   │   ├── JwtTokenProvider.java        # JWT creation & validation
│   │   ├── JwtAuthenticationFilter.java # OncePerRequestFilter
│   │   └── CustomUserDetailsService.java
│   ├── service/
│   │   ├── AuthService.java             # Login/register/MFA logic
│   │   └── SecureDataService.java       # Encrypt/decrypt business logic
│   └── util/
│       ├── AESEncryptionUtil.java       # AES-256-GCM encrypt/decrypt
│       ├── HashUtil.java                # SHA-256 hashing
│       └── TotpUtil.java               # TOTP MFA generation/validation
├── src/main/resources/
│   ├── application.properties           # DB, JWT, server config
│   └── data.sql                         # Seed admin user
└── src/test/java/com/secureapi/
    ├── AuthControllerTest.java
    └── CryptoUtilsTest.java
```

---

### 1. Build Configuration

#### [NEW] [pom.xml](file:///d:/java/secure-api/pom.xml)

Spring Boot 3.4.x parent with dependencies:
- `spring-boot-starter-web` — REST APIs
- `spring-boot-starter-security` — Security filter chain
- `spring-boot-starter-data-jpa` — JPA/Hibernate
- `spring-boot-starter-validation` — `@Valid`, `@NotBlank`, etc.
- `com.h2database:h2` — In-memory database
- `io.jsonwebtoken:jjwt-api/impl/jackson` (0.12.6) — JWT library
- `dev.samstevens.totp:totp` (1.7.1) — TOTP MFA
- `spring-boot-starter-test` + `spring-security-test` — Testing

---

### 2. Security Configuration

#### [NEW] [SecurityConfig.java](file:///d:/java/secure-api/src/main/java/com/secureapi/config/SecurityConfig.java)

- Stateless session management (`SessionCreationPolicy.STATELESS`)
- Public endpoints: `/api/auth/**`, `/h2-console/**`
- Role-guarded endpoints: `/api/admin/**` requires `ROLE_ADMIN`
- All other endpoints require authentication
- JWT filter registered before `UsernamePasswordAuthenticationFilter`
- CSRF disabled (stateless JWT architecture)
- Security headers: `X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security`

#### [NEW] [CorsConfig.java](file:///d:/java/secure-api/src/main/java/com/secureapi/config/CorsConfig.java)

- Restrict origins, methods, headers
- Credential support for JWT cookies (optional)

---

### 3. Authentication & JWT

#### [NEW] [JwtTokenProvider.java](file:///d:/java/secure-api/src/main/java/com/secureapi/security/JwtTokenProvider.java)

- Generate JWT with `HS512` algorithm using a 512-bit secret
- Token includes: subject (username), roles, issued-at, expiration (15 min)
- Validate token signature, expiry, and claims
- Extract username and roles from token

#### [NEW] [JwtAuthenticationFilter.java](file:///d:/java/secure-api/src/main/java/com/secureapi/security/JwtAuthenticationFilter.java)

- Extends `OncePerRequestFilter`
- Extracts `Bearer` token from `Authorization` header
- Validates and sets `SecurityContextHolder` authentication
- Skips filter for public endpoints

#### [NEW] [CustomUserDetailsService.java](file:///d:/java/secure-api/src/main/java/com/secureapi/security/CustomUserDetailsService.java)

- Implements `UserDetailsService`
- Loads user by username from `UserRepository`
- Maps `Role` enum to Spring Security `GrantedAuthority`

---

### 4. Authentication Service & Controllers

#### [NEW] [AuthService.java](file:///d:/java/secure-api/src/main/java/com/secureapi/service/AuthService.java)

- **Register**: Validate input → check duplicate username → BCrypt hash password → save user with `ROLE_USER`
- **Login**: Authenticate via `AuthenticationManager` → check MFA if enabled → generate JWT
- **MFA Setup**: Generate TOTP secret → return QR code URI
- **MFA Verify**: Validate TOTP code against stored secret → enable MFA on user

#### [NEW] [AuthController.java](file:///d:/java/secure-api/src/main/java/com/secureapi/controller/AuthController.java)

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/auth/register` | POST | Public | Register new user |
| `/api/auth/login` | POST | Public | Login, returns JWT |
| `/api/auth/mfa/setup` | POST | Authenticated | Generate MFA secret |
| `/api/auth/mfa/verify` | POST | Authenticated | Verify & enable MFA |

---

### 5. RBAC & Protected Endpoints

#### [NEW] [SecureDataController.java](file:///d:/java/secure-api/src/main/java/com/secureapi/controller/SecureDataController.java)

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/data/encrypt` | POST | USER/ADMIN | Encrypt plaintext via AES-256 |
| `/api/data/decrypt` | POST | USER/ADMIN | Decrypt ciphertext via AES-256 |
| `/api/data/hash` | POST | USER/ADMIN | SHA-256 hash of input |
| `/api/data/profile` | GET | USER/ADMIN | Get authenticated user profile |

#### [NEW] [AdminController.java](file:///d:/java/secure-api/src/main/java/com/secureapi/controller/AdminController.java)

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/api/admin/users` | GET | ADMIN only | List all users |
| `/api/admin/users/{id}/role` | PUT | ADMIN only | Change user role |

---

### 6. Cryptography Utilities

#### [NEW] [AESEncryptionUtil.java](file:///d:/java/secure-api/src/main/java/com/secureapi/util/AESEncryptionUtil.java)

- **AES-256-GCM** (Galois/Counter Mode) — authenticated encryption
- Random 12-byte IV per encryption (prepended to ciphertext)
- Key derived from configurable secret via `PBKDF2WithHmacSHA256` (310,000 iterations)
- Base64-encoded output
- Thread-safe, no shared state

#### [NEW] [HashUtil.java](file:///d:/java/secure-api/src/main/java/com/secureapi/util/HashUtil.java)

- SHA-256 hashing with `MessageDigest`
- Hex-encoded output
- Constant-time comparison method to prevent timing attacks

#### [NEW] [TotpUtil.java](file:///d:/java/secure-api/src/main/java/com/secureapi/util/TotpUtil.java)

- Generate TOTP secret key
- Generate `otpauth://` URI for QR scanning
- Verify TOTP code with time-window tolerance

---

### 7. Input Validation & Attack Protection

**SQL Injection Protection:**
- Spring Data JPA uses parameterized queries by default
- No raw SQL or string concatenation
- Documented in code comments

**XSS Protection:**
- Input sanitization in DTOs using `@Pattern` regex constraints
- Response headers: `X-XSS-Protection`, `Content-Security-Policy`
- HTML entity encoding on output

**Validation:**
- All DTOs annotated with `@NotBlank`, `@Size`, `@Email`, `@Pattern`
- Controller methods use `@Valid` annotation
- Global exception handler returns sanitized error responses

#### [NEW] [GlobalExceptionHandler.java](file:///d:/java/secure-api/src/main/java/com/secureapi/config/GlobalExceptionHandler.java)

- Handle `MethodArgumentNotValidException` → 400 with field errors
- Handle `AuthenticationException` → 401
- Handle `AccessDeniedException` → 403
- Generic fallback → 500 (never leak stack traces)

---

### 8. Data Model

#### [NEW] [User.java](file:///d:/java/secure-api/src/main/java/com/secureapi/model/User.java)

```java
@Entity
public class User {
    @Id @GeneratedValue Long id;
    @Column(unique = true) String username;
    String password;           // BCrypt hashed
    @Enumerated Role role;     // USER, ADMIN
    boolean mfaEnabled;
    String mfaSecret;          // TOTP secret (encrypted at rest)
}
```

#### [NEW] [Role.java](file:///d:/java/secure-api/src/main/java/com/secureapi/model/Role.java)

```java
public enum Role { USER, ADMIN }
```

---

### 9. Configuration

#### [NEW] [application.properties](file:///d:/java/secure-api/src/main/resources/application.properties)

```properties
# Server
server.port=8080

# H2 Database
spring.datasource.url=jdbc:h2:mem:securedb
spring.h2.console.enabled=true

# JWT
app.jwt.secret=<generated-512-bit-key>
app.jwt.expiration-ms=900000

# AES
app.aes.secret=<generated-256-bit-key>

# Security Headers
server.servlet.session.cookie.http-only=true
server.servlet.session.cookie.secure=true
```

#### [NEW] [data.sql](file:///d:/java/secure-api/src/main/resources/data.sql)

Seed an admin user with BCrypt-hashed password for immediate testing.

---

### 10. Tests

#### [NEW] [AuthControllerTest.java](file:///d:/java/secure-api/src/test/java/com/secureapi/AuthControllerTest.java)

- Test register → login → access protected endpoint flow
- Test invalid credentials → 401
- Test non-admin accessing `/api/admin/**` → 403

#### [NEW] [CryptoUtilsTest.java](file:///d:/java/secure-api/src/test/java/com/secureapi/CryptoUtilsTest.java)

- AES encrypt → decrypt roundtrip
- SHA-256 hash determinism
- TOTP generation and verification

---

## Threat Model (documented in code)

| Threat | Mitigation |
|--------|-----------|
| Credential theft | BCrypt (cost 12) + optional TOTP MFA |
| Token forgery | HS512 JWT with 512-bit secret, 15-min expiry |
| Data exposure | AES-256-GCM encryption at rest |
| SQL Injection | JPA parameterized queries, no raw SQL |
| XSS | Input validation, sanitized responses, CSP headers |
| CSRF | Disabled (stateless JWT, no cookies as auth) |
| Brute force | Rate limiting comments (production: use Spring Cloud Gateway) |
| Man-in-the-middle | HTTPS enforcement via HSTS headers |
| Privilege escalation | RBAC with method-level `@PreAuthorize` |

---

## User Review Required

> [!IMPORTANT]
> **Database Choice**: Using **H2 in-memory** for zero-setup demo. Data resets on restart. For production, swap to PostgreSQL/MySQL by changing `application.properties`. Is this acceptable?

> [!IMPORTANT]
> **Maven Wrapper**: Since Maven is not installed on your system, the project will include `mvnw.cmd` (Maven Wrapper). You'll run commands like `.\mvnw.cmd spring-boot:run` instead of `mvn spring-boot:run`. This downloads Maven automatically on first run.

> [!NOTE]
> **Java 25 Compatibility**: Spring Boot 3.4.x supports Java 25. The project will target Java 25 in `pom.xml`.

---

## Verification Plan

### Automated Tests
```bash
.\mvnw.cmd test
```
- Unit tests for crypto utilities
- Integration tests for auth flow

### Manual Verification (via cURL / Postman)
1. **Register**: `POST /api/auth/register` with username/password
2. **Login**: `POST /api/auth/login` → receive JWT
3. **Access protected endpoint**: `GET /api/data/profile` with `Authorization: Bearer <token>`
4. **AES Encryption**: `POST /api/data/encrypt` with plaintext → get ciphertext
5. **Admin access**: `GET /api/admin/users` with admin JWT → 200, with user JWT → 403
6. **Invalid input**: Send XSS payload → get validation error
7. **MFA flow**: Setup → scan QR → verify code → login with TOTP

### Sample cURL Commands (provided in README)
Full Postman-equivalent cURL examples will be included in a `README.md` file.
