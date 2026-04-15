package com.secureapi.model;

/**
 * SECURITY DECISION: Role-Based Access Control (RBAC)
 * 
 * Using a simple enum for roles provides type-safety and prevents
 * role injection attacks that could occur with String-based roles.
 * 
 * RBAC ensures that users can only access resources appropriate
 * to their assigned role, following the Principle of Least Privilege.
 */
public enum Role {
    ROLE_USER,
    ROLE_ADMIN
}
