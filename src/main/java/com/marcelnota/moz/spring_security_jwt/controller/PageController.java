package com.marcelnota.moz.spring_security_jwt.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

import org.springframework.security.core.Authentication;
import org.springframework.ui.Model;

@Controller
public class PageController {

    @GetMapping({"/", "/login"})
    public String loginPage() {
        return "login";
    }

    @GetMapping("/register")
    public String registerPage() {
        return "register";
    }

    @GetMapping("/dashboard")
    public String dashboardPage(
            Authentication authentication,
            Model model) {

        model.addAttribute("email", authentication.getName());

        model.addAttribute(
                "authorities",
                authentication.getAuthorities()
        );

        return "dashboard";
    }
}