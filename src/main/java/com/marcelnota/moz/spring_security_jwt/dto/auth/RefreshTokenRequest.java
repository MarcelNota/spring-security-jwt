package com.marcelnota.moz.spring_security_jwt.dto.auth;

/**
 * Representa os dados recebidos pela API
 * quando o cliente solicita a renovação dos tokens.
 *
 * O cliente envia o Refresh Token no corpo do pedido JSON.
 */
public record RefreshTokenRequest(

        // Token utilizado para solicitar uma nova autenticação.
        String refreshToken

) {
}