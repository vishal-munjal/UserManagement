package com.UserManagement.controller;


import com.UserManagement.dto.AuthRequest;
import com.UserManagement.dto.AuthResponse;
import com.UserManagement.dto.RegisterRequest;
import com.UserManagement.service.AuthService;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    @PostMapping("/register")
    public String register(@RequestBody RegisterRequest request) {
        authService.register(request);
        return "User registered successfully";
    }

    @PostMapping("/login")
    public AuthResponse login(@RequestBody AuthRequest request) {
        return authService.login(request);
    }
    @Autowired
    public AuthController(AuthService authService) {
        this.authService = authService;
    }
}

