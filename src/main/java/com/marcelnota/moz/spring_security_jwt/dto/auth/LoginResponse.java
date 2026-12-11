package com.marcelnota.moz.spring_security_jwt.dto.auth;

public record LoginResponse(
        String accessToken,
        String tokenType,
        String refreshToken
) {
}