package com.darthchild.aurthor.starter.jwt;

import com.darthchild.aurthor.starter.model.RefreshToken;
import com.darthchild.aurthor.starter.repo.RefreshTokenRepository;
import com.darthchild.aurthor.starter.repo.UserRepository;
import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.transaction.Transactional;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import com.darthchild.aurthor.starter.config.AurthorSecurityProperties;
import javax.crypto.SecretKey;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * Helper class to generate and validate JWTs
 */
@Component
@Slf4j
public class JwtUtils {

    @Autowired
    private AurthorSecurityProperties properties;

    /**
     * Generates a JWT access or refresh token for a given username and additional claims
     * @return signed JWT as a compact <b>Base64Url</b> encoded string
     */
    public String generateAccessToken(String username, Map<String, Object> claims) {

        return Jwts.builder()
                .claims(claims)
                .subject(username)
                .issuedAt(new Date(System.currentTimeMillis()))
                .expiration(new Date(System.currentTimeMillis()
                        + properties.getAccessTokenExpiration().toMillis()))
                .signWith(getKey())
                .compact();
    }

    /**
     * Validates the given JWT token by verifying its signature and parsing its claims.
     *
     * @param token the JWT token string to validate
     * @return true if the token is well-formed, has a valid signature, and is not expired or unsupported; false otherwise
     */
    public boolean validateAccessToken(String token) {
        try {
            Jwts.parser()
                    .verifyWith(getKey())
                    .build()
                    .parseSignedClaims(token);
            return true;
        } catch (MalformedJwtException e) {
            log.warn("Invalid JWT token: {}", e.getMessage());
        } catch (ExpiredJwtException e) {
            log.warn("JWT token is expired: {}", e.getMessage());
        } catch (UnsupportedJwtException e) {
            log.warn("JWT token is unsupported: {}", e.getMessage());
        } catch (IllegalArgumentException e) {
            log.warn("JWT claims string is empty: {}", e.getMessage());
        }
        return false;
    }

    /**
     * decodes the provided Base64 encoded secret key and returns a
     * SecretKey object for signing and verifying JWTs
     */
    private SecretKey getKey() {
        byte[] keyBytes = Decoders.BASE64.decode(properties.getSecret());
        return Keys.hmacShaKeyFor(keyBytes);
    }

    /**
     * Extracts the JWT token string from the Authorization header
     */
    public String extractToken(HttpServletRequest request) {
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer "))
            // remove Bearer prefix
            return authHeader.substring(7);
        return null;
    }

    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    private <T> T extractClaim(String token, Function<Claims, T> claimResolver) {
        final Claims claims = extractAllClaims(token);
        return claimResolver.apply(claims);
    }

    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getKey())
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    private Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }
}
