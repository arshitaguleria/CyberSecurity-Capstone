package com.secureapi;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.secureapi.dto.LoginRequest;
import com.secureapi.dto.RegisterRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import static org.hamcrest.Matchers.*;

/**
 * Integration tests for authentication endpoints.
 * 
 * Tests the complete auth flow:
 * 1. Register a new user
 * 2. Login with valid credentials
 * 3. Access protected endpoint with JWT
 * 4. Admin endpoint access control
 * 5. Invalid credentials handling
 * 6. Input validation (XSS prevention)
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
public class AuthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    private static String userJwtToken;
    private static String adminJwtToken;

    // === Registration Tests ===

    @Test
    @Order(1)
    @DisplayName("Register: Should create new user and return JWT")
    void testRegisterSuccess() throws Exception {
        RegisterRequest request = new RegisterRequest();
        request.setUsername("newuser1");
        request.setPassword("SecureP@ss1");
        request.setEmail("newuser1@test.com");

        MvcResult result = mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.username").value("newuser1"))
                .andExpect(jsonPath("$.role").value("ROLE_USER"))
                .andReturn();

        // Extract token for subsequent tests
        String responseBody = result.getResponse().getContentAsString();
        userJwtToken = objectMapper.readTree(responseBody).get("token").asText();
    }

    @Test
    @Order(2)
    @DisplayName("Register: Should reject duplicate username")
    void testRegisterDuplicateUsername() throws Exception {
        RegisterRequest request = new RegisterRequest();
        request.setUsername("newuser1"); // Already registered
        request.setPassword("SecureP@ss2");
        request.setEmail("another@test.com");

        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("Username is already taken"));
    }

    @Test
    @Order(3)
    @DisplayName("Register: Should reject weak password")
    void testRegisterWeakPassword() throws Exception {
        RegisterRequest request = new RegisterRequest();
        request.setUsername("weakuser");
        request.setPassword("weak"); // Too short, no uppercase/special
        request.setEmail("weak@test.com");

        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors").isNotEmpty());
    }

    // === Login Tests ===

    @Test
    @Order(4)
    @DisplayName("Login: Should authenticate and return JWT")
    void testLoginSuccess() throws Exception {
        LoginRequest request = new LoginRequest();
        request.setUsername("newuser1");
        request.setPassword("SecureP@ss1");

        mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.username").value("newuser1"));
    }

    @Test
    @Order(5)
    @DisplayName("Login: Should reject invalid credentials")
    void testLoginInvalidCredentials() throws Exception {
        LoginRequest request = new LoginRequest();
        request.setUsername("newuser1");
        request.setPassword("WrongP@ss1");

        mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isUnauthorized());
    }

    // === Protected Endpoint Tests ===

    @Test
    @Order(6)
    @DisplayName("Profile: Should return user data with valid JWT")
    void testProfileWithValidToken() throws Exception {
        // First login to get a fresh token
        LoginRequest loginReq = new LoginRequest();
        loginReq.setUsername("newuser1");
        loginReq.setPassword("SecureP@ss1");

        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(loginReq)))
                .andExpect(status().isOk())
                .andReturn();

        String token = objectMapper.readTree(
                loginResult.getResponse().getContentAsString()).get("token").asText();

        // Access protected endpoint with the token
        mockMvc.perform(get("/api/data/profile")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("newuser1"))
                .andExpect(jsonPath("$.authenticated").value(true));
    }

    @Test
    @Order(7)
    @DisplayName("Profile: Should reject request without JWT")
    void testProfileWithoutToken() throws Exception {
        mockMvc.perform(get("/api/data/profile"))
                .andExpect(status().isUnauthorized());
    }

    // === RBAC Tests ===

    @Test
    @Order(8)
    @DisplayName("Admin: Regular user should be denied admin access (403)")
    void testAdminEndpointDeniedForUser() throws Exception {
        // Login as regular user
        LoginRequest loginReq = new LoginRequest();
        loginReq.setUsername("newuser1");
        loginReq.setPassword("SecureP@ss1");

        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(loginReq)))
                .andExpect(status().isOk())
                .andReturn();

        String userToken = objectMapper.readTree(
                loginResult.getResponse().getContentAsString()).get("token").asText();

        // Try to access admin endpoint
        mockMvc.perform(get("/api/admin/users")
                .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isForbidden());
    }

    // === XSS Prevention Tests ===

    @Test
    @Order(9)
    @DisplayName("XSS: Should reject username with script tags")
    void testXssPreventionInUsername() throws Exception {
        RegisterRequest request = new RegisterRequest();
        request.setUsername("<script>alert('xss')</script>");
        request.setPassword("SecureP@ss1");
        request.setEmail("xss@test.com");

        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.username").isNotEmpty());
    }

    @Test
    @Order(10)
    @DisplayName("XSS: Should reject SQL injection in username")
    void testSqlInjectionPrevention() throws Exception {
        RegisterRequest request = new RegisterRequest();
        request.setUsername("'; DROP TABLE users; --");
        request.setPassword("SecureP@ss1");
        request.setEmail("sql@test.com");

        mockMvc.perform(post("/api/auth/register")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.username").isNotEmpty());
    }
}
