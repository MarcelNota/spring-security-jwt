package com.marcelnota.moz.spring_security_jwt.dto.auth;

public record RegisterResponse(
        String message,
        String email
) {
}