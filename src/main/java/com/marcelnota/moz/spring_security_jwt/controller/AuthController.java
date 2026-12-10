package com.marcelnota.moz.spring_security_jwt.controller;

import com.marcelnota.moz.spring_security_jwt.dto.auth.RegisterRequest;
import com.marcelnota.moz.spring_security_jwt.service.AuthService;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public String register(
            @RequestParam String name,
            @RequestParam String email,
            @RequestParam String password,
            RedirectAttributes redirectAttributes) {

        try {

            RegisterRequest request =
                    new RegisterRequest(name, email, password);

            authService.register(request);

            redirectAttributes.addFlashAttribute(
                    "successMessage",
                    "Account created successfully."
            );

            return "redirect:/login";

        } catch (ResponseStatusException exception) {

            redirectAttributes.addFlashAttribute(
                    "errorMessage",
                    exception.getReason()
            );

            return "redirect:/register";
        }
    }
}