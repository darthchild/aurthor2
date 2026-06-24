package com.darthchild.aurthor.starter.service;

import com.darthchild.aurthor.starter.jwt.JwtUtils;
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

    /**
     * Converts client's incoming data which is in UserDTO form to
     * User and Role entities, then saves them in the database
     */
    public Boolean register(UserDTO dto){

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
     * with the provided username & password, passes it to the AuthManager. Then attempts
     * authentication, if successful it issues a JWT token for the user; otherwise returns an
     * error message.
     */
    public String verifyUser(UserDTO dto){
        log.info("Received login request for username: '{}'", dto.getUsername());
        try{
            Authentication authentication = authManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            dto.getUsername(),
                            dto.getPassword())
            );
            log.info("Authentication successful for user '{}', generating JWT token", dto.getUsername());
            return jwtUtils.generateToken(dto.getUsername(),new HashMap<>());
        } catch (Exception e){
            log.warn(
                    "Authentication failed for user '{}'. Reason: {} - {}",
                    dto.getUsername(),
                    e.getClass().getSimpleName(),
                    e.getMessage()
            );
            return null;
        }





    }

}
