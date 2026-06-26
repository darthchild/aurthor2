package com.darthchild.aurthor.starter.service;

import com.darthchild.aurthor.starter.model.User;
import com.darthchild.aurthor.starter.model.UserPrincipal;
import com.darthchild.aurthor.starter.repo.UserRepository;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NullMarked;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

/**
 * Loads user's details from the database and adapts them for Spring Security's
 * authentication and authorization mechanisms
 */
@Service
@Slf4j
public class UserDetailsServiceImpl implements UserDetailsService {

    @Autowired
    UserRepository userRepository;

    @Override
    @NullMarked
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {

        log.debug("Attempting to load user '{}'", username);
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> {
                    log.warn("User lookup failed. Username '{}' not found in database", username);
                    return new UsernameNotFoundException("User not found: " + username);
                });
        log.debug("Successfully loaded user '{}' with roles: {}", user.getUsername(), user.getRoles());
        return new UserPrincipal(user);
    }

    public boolean userExists(String username) {
        try {
            return userRepository.findByUsername(username).isPresent();
        } catch (Exception e) {
            System.err.println("Error checking user existence: " + e.getMessage());
            return false;
        }
    }
}
