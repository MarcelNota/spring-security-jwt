package com.marcelnota.moz.spring_security_jwt.dto.auth;

public record LoginRequest(
        String email,
        String password
) {
}