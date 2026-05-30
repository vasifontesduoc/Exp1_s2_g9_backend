package com.minimarket.controller;

import com.minimarket.dto.LoginRequestDTO;
import com.minimarket.dto.LoginResponseDTO;
import com.minimarket.security.util.JwtUtil;
import jakarta.validation.Valid;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final AuthenticationManager authenticationManager;

    private final JwtUtil jwtUtil = new JwtUtil();

    public AuthController(AuthenticationManager authenticationManager) {
        this.authenticationManager = authenticationManager;
    }

    @PostMapping("/login")
    public LoginResponseDTO login(@Valid @RequestBody LoginRequestDTO request){

        try {

            Authentication authentication = authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getUsername(),
                            request.getPassword()));

            String token = jwtUtil.generateToken(authentication.getName());

            return new LoginResponseDTO(token);

        } catch (AuthenticationException e) {
            throw new RuntimeException("Usuario o contraseña incorrectos");
        }
    }
}
