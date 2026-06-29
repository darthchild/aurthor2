package com.darthchild.aurthor.starter.service;

import com.darthchild.aurthor.starter.config.AurthorSecurityProperties;
import com.darthchild.aurthor.starter.model.RefreshToken;
import com.darthchild.aurthor.starter.repo.RefreshTokenRepository;
import com.darthchild.aurthor.starter.repo.UserRepository;
import jakarta.transaction.Transactional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

@Service
public class RefreshTokenService {

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;
    @Autowired
    private UserRepository userRepository;
    @Autowired
    private AurthorSecurityProperties properties;

    /**
     * Generates a refresh token for the given username and saves it in the database
     * @return the generated RefreshToken entity
     */
    public RefreshToken generateRefreshToken(String username) {

        // creates a secure random Base64 URL encoded string to be used as a refresh token
        SecureRandom secureRandom = new SecureRandom();
        byte[] randomBytes = new byte[64];
        secureRandom.nextBytes(randomBytes);
        String tokenString = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);

        RefreshToken refreshToken = RefreshToken.builder()
                .user(userRepository.findByUsername(username).get())
                .token(tokenString)
                .expiryDate(Instant.now().plus(properties.getRefreshTokenExpiration()))
                .build();

        return refreshTokenRepository.save(refreshToken);
    }

    public boolean validateRefreshToken(String receivedToken){

        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findByToken(receivedToken);
        if(tokenOpt.isEmpty()) return false;

        RefreshToken token = tokenOpt.get();
        if(token.getExpiryDate().isBefore(Instant.now())) {
            refreshTokenRepository.delete(token);
            return false;
        }
        return true;
    }

    public String getUsernameFromRefreshToken(String token){
        Optional<RefreshToken> tokenOpt = refreshTokenRepository.findByToken(token);
        return tokenOpt.get().getUser().getUsername();
    }

    @Transactional
    // any derived query that modifies the database must be executed within a database transaction.
    public void deleteRefreshToken(String token){
        refreshTokenRepository.deleteByToken(token);
    }

}
