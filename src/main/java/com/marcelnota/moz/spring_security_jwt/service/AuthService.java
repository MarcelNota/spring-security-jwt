package com.marcelnota.moz.spring_security_jwt.service;

import com.marcelnota.moz.spring_security_jwt.data.entity.AppUser;
import com.marcelnota.moz.spring_security_jwt.data.repository.AppUserRepository;
import com.marcelnota.moz.spring_security_jwt.dto.auth.RegisterRequest;
import com.marcelnota.moz.spring_security_jwt.dto.auth.RegisterResponse;

import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.Locale;

@Service
public class AuthService {

    private final AppUserRepository appUserRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthService(
            AppUserRepository appUserRepository,
            PasswordEncoder passwordEncoder) {

        this.appUserRepository = appUserRepository;
        this.passwordEncoder = passwordEncoder;
    }

    public RegisterResponse register(RegisterRequest request) {

        if (request == null
                || request.name() == null
                || request.name().isBlank()
                || request.email() == null
                || request.email().isBlank()
                || request.password() == null
                || request.password().length() < 8) {

            throw new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Valid name, email and password are required."
            );
        }

        String email = request.email()
                .trim()
                .toLowerCase(Locale.ROOT);

        if (appUserRepository.findByEmail(email).isPresent()) {

            throw new ResponseStatusException(
                    HttpStatus.CONFLICT,
                    "Email already registered."
            );
        }

        AppUser user = new AppUser(
                request.name().trim(),
                email,
                passwordEncoder.encode(request.password()),
                "USER"
        );

        appUserRepository.save(user);

        return new RegisterResponse(
                "Account created successfully.",
                user.getEmail()
        );
    }
}