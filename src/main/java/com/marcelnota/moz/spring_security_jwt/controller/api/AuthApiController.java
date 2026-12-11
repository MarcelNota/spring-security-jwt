package com.marcelnota.moz.spring_security_jwt.controller.api;

import com.marcelnota.moz.spring_security_jwt.dto.auth.LoginRequest;
import com.marcelnota.moz.spring_security_jwt.dto.auth.LoginResponse;
import com.marcelnota.moz.spring_security_jwt.security.jwt.JwtService;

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

    public AuthApiController(
            AuthenticationManager authenticationManager,
            JwtService jwtService) {

        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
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

            String token = jwtService.generateToken(authentication);

            return ResponseEntity.ok(
                    new LoginResponse(token, "Bearer")
            );

        } catch (AuthenticationException exception) {

            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("message", "Invalid email or password."));
        }
    }
}