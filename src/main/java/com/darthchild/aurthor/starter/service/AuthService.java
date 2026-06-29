package com.darthchild.aurthor.starter.service;

import com.darthchild.aurthor.starter.jwt.JwtUtils;
import com.darthchild.aurthor.starter.model.AuthResponse;
import com.darthchild.aurthor.starter.model.Role;
import com.darthchild.aurthor.starter.model.User;
import com.darthchild.aurthor.starter.model.UserDTO;
import com.darthchild.aurthor.starter.repo.RoleRepository;
import com.darthchild.aurthor.starter.repo.UserRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Set;

@Service
@Slf4j
public class AuthService {

    @Autowired
    private UserRepository userRepository;
    @Autowired
    private RoleRepository roleRepository;
    @Autowired
    private PasswordEncoder passwordEncoder;
    @Autowired
    private AuthenticationManager authManager;
    @Autowired
    private JwtUtils jwtUtils;
    @Autowired
    private RefreshTokenService refreshTokenService;


    /**
     * Converts client's incoming data which is in UserDTO form to
     * User and Role entities, then saves them in the database
     */
    public Boolean registerUser(UserDTO dto){

        log.debug("Registration request received for username '{}'", dto.getUsername());

        if(userRepository.existsByUsername(dto.getUsername())){
            log.warn("User with username {} already exists, registration failed!", dto.getUsername());
            return false;
        }

        User savedUser = userRepository.save(User.builder()
                .username(dto.getUsername())
                .password(passwordEncoder.encode(dto.getPassword()))
                .enabled(dto.getEnabled())
                .build()
        );

        Set<String> roleSet = dto.getRoles();
        for(String role : roleSet){
            roleRepository.save(Role.builder()
                    .role(role)
                    .user(savedUser)
                    .build()
            );
        }
        log.info("User '{}' registered successfully with roles: {}", savedUser.getUsername(), roleSet);
        return savedUser.getId() != null;
    }

    /**
     * Verifies the user's credentials by authenticating with the {@link AuthenticationManager}
     * <p>
     * It creates an unauthenticated <b>Authentication</b> object (using <b>UsernamePasswordAuthenticationToken</b>)
     * with the provided credentials, passes it to the AuthManager. Then attempts
     * authentication
     * @return JWT access token and a refresh token, if auth succeeds
     */
    public AuthResponse loginUser(UserDTO dto){
        log.info("Received login request for username: '{}'", dto.getUsername());
        try{
            Authentication authentication = authManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            dto.getUsername(),
                            dto.getPassword())
            );
            log.info("Authentication successful for user '{}', generating JWT tokens", dto.getUsername());

            return new AuthResponse(
                    jwtUtils.generateAccessToken(dto.getUsername(),new HashMap<>()),
                    refreshTokenService.generateRefreshToken(dto.getUsername()).getToken()
            );
        }
        catch (Exception e){
            log.warn(
                    "Authentication failed for user '{}'. Reason: {} - {}",
                    dto.getUsername(),
                    e.getClass().getSimpleName(),
                    e.getMessage()
            );
            return null;
        }
    }

    /**
     * Validates the provided refresh token (deletes it if expired) and generates
     * a new access token if valid.
     * @return an AuthResponse containing the new access token, or null if the refresh token is invalid
     */
    public AuthResponse refreshToken(String refreshToken) {

        log.info("Received request to refresh Access Token using Refresh Token");

        if (!refreshTokenService.validateRefreshToken(refreshToken)) {
            log.warn("Invalid refresh token: {}", refreshToken);
            return null;
        }

        log.info("Refresh Token is valid, generating new Access Token");
        String username = refreshTokenService.getUsernameFromRefreshToken(refreshToken);

        return AuthResponse.builder()
                .accessToken(jwtUtils.generateAccessToken(username, new HashMap<>()))
                .build();
    }

    public void logoutUser(String refreshToken) {
        log.info("Received request to delete Refresh Token");
        refreshTokenService.deleteRefreshToken(refreshToken);
        log.info("Refresh Token deleted successfully");
    }
}
