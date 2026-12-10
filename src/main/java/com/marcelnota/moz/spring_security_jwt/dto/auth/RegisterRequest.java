package com.marcelnota.moz.spring_security_jwt.dto.auth;

public record RegisterRequest(
        String name,
        String email,
        String password
) {
}