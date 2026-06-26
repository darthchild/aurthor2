package com.darthchild.aurthor.starter.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import java.util.ArrayList;
import java.util.List;

/**
 * Binds properties from application.yml starting with "aurthor.security.jwt"
 */
@Data
@ConfigurationProperties(prefix = "aurthor.security.jwt")
public class JwtSecurityProperties {

    // to enable the JWT security autoconfiguration.
    private Boolean enabled = true;

    // secret key used to sign the JWT token. Must be at least 256 bits (32+ characters).
    private String secret;

    // JWT token expiration time in milliseconds (default: 20 mins).
    private long expirationMs = 1200000;

    // List of public endpoints
    private List<String> publicEndpoints = new ArrayList<>();

    // to enable demo users creation in database on application startup
    private Boolean initDemoUsers = false;

    private String frontendUrl = "";

}