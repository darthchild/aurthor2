package com.darthchild.aurthor.starter.controller;

import com.darthchild.aurthor.starter.model.AuthResponse;
import com.darthchild.aurthor.starter.model.UserDTO;
import com.darthchild.aurthor.starter.service.AuthService;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/auth")
public class AuthController {

    @Autowired
    private AuthService authService;

    /**
     * @return <b>ResponseEntity</b> with Base64Url encoded <b>JWT token string</b>
     * if authenticated, else error message
     */
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody UserDTO userDTO){
        AuthResponse response = authService.loginUser(userDTO);
        return ResponseEntity.ok(response);
    }

    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody UserDTO userDTO){
        if(authService.registerUser(userDTO))
            return ResponseEntity
                    .status(HttpStatus.CREATED)
                    .body("User created successfully!");
        else return ResponseEntity
                .status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body("User creation failed, check logs");
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody Map<String, String> body) {
        String refreshToken = body.get("refreshToken");
        AuthResponse response = authService.refreshToken(refreshToken);

        if(response == null)
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body("Failed to refresh token, check logs");
        return ResponseEntity.ok(response);
    }

    @PostMapping("/logout")
    public ResponseEntity<?> logout(@RequestBody Map<String, String> body) {
        String refreshToken = body.get("refreshToken");
        authService.logoutUser(refreshToken);
        return ResponseEntity.ok("Logged out successfully");
    }
}
