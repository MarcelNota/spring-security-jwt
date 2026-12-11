package com.marcelnota.moz.spring_security_jwt.controller.api;

import com.marcelnota.moz.spring_security_jwt.data.entity.AppUser;
import com.marcelnota.moz.spring_security_jwt.dto.auth.LoginRequest;
import com.marcelnota.moz.spring_security_jwt.dto.auth.LoginResponse;
import com.marcelnota.moz.spring_security_jwt.security.jwt.JwtService;
import com.marcelnota.moz.spring_security_jwt.service.RefreshTokenService;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.web.bind.annotation.*;

import java.util.Locale;
import java.util.Map;

@RestController
@RequestMapping("/api/auth")
public class AuthApiController {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;

    public AuthApiController(
            AuthenticationManager authenticationManager,
            JwtService jwtService,
            RefreshTokenService refreshTokenService) {

        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(
            @RequestBody LoginRequest request) {

        if (request == null
                || request.email() == null
                || request.email().isBlank()
                || request.password() == null
                || request.password().isBlank()) {

            return ResponseEntity.badRequest()
                    .body(Map.of("message", "Email and password are required."));
        }

        try {

            var authenticationRequest =
                    new UsernamePasswordAuthenticationToken(
                            request.email().trim().toLowerCase(Locale.ROOT),
                            request.password()
                    );

            var authentication =
                    authenticationManager.authenticate(authenticationRequest);

            // 1. Gerar Access Token
            String accessToken = jwtService.generateToken(authentication);

            // 2. Obter o utilizador autenticado
            AppUser user = (AppUser) authentication.getPrincipal();

            // 3. Gerar Refresh Token
            String refreshToken =
                    refreshTokenService.createRefreshToken(user);

            // 4. Devolver os dois tokens
            return ResponseEntity.ok(
                    new LoginResponse(
                            accessToken,
                            "Bearer",
                            refreshToken
                    )
            );

        } catch (AuthenticationException exception) {

            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("message", "Invalid email or password."));
        }
    }
}