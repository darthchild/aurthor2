package com.darthchild.aurthor.starter.config;

import com.darthchild.aurthor.starter.jwt.JwtFilter;
import com.darthchild.aurthor.starter.model.Role;
import com.darthchild.aurthor.starter.model.User;
import com.darthchild.aurthor.starter.repo.RoleRepository;
import com.darthchild.aurthor.starter.repo.UserRepository;
import jakarta.annotation.PostConstruct;
import jakarta.transaction.Transactional;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;

import java.time.Duration;
import java.util.Base64;
import java.util.ArrayList;
import java.util.List;

@AutoConfiguration
@AutoConfigureBefore(name = {
        "org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration",
        "org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration",
        "org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration",
        "org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration"
})
@EnableWebSecurity
@EnableMethodSecurity
@ComponentScan(basePackages = {
        "com.darthchild.aurthor.starter.controller",
        "com.darthchild.aurthor.starter.jwt",
        "com.darthchild.aurthor.starter.service"
})
@EntityScan(basePackages = "com.darthchild.aurthor.starter.model")
@EnableJpaRepositories(basePackages = "com.darthchild.aurthor.starter.repo")
@EnableConfigurationProperties(AurthorSecurityProperties.class)
@ConditionalOnProperty(prefix = "aurthor.security.jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@Slf4j
public class AurthorSecurityAutoConfiguration {

    private final UserDetailsService userDetailsService;
    private final JwtFilter jwtFilter;
    private final AurthorSecurityProperties properties;

    public AurthorSecurityAutoConfiguration(UserDetailsService userDetailsService,
                                            JwtFilter jwtFilter,
                                            AurthorSecurityProperties properties) {
        this.userDetailsService = userDetailsService;
        this.jwtFilter = jwtFilter;
        this.properties = properties;
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

        // SLF4J Welcome Message
        log.info("""
                
                ====================================================
                🛡️ Aurthor Security Starter Loaded
                JWT Enabled: {}
                Frontend URL: {}
                Public Endpoints: {}
                JWT expiration time: {}
                Refresh Token expiration time: {}
                ====================================================
                """,
                properties.getEnabled(),
                properties.getFrontendUrl(),
                properties.getPublicEndpoints(),
                properties.getAccessTokenExpiration(),
                properties.getRefreshTokenExpiration()
        );

        List<String> permitAllPaths = new ArrayList<>();
        permitAllPaths.add("/auth/**");
        permitAllPaths.add("/v3/api-docs/**"); // Default Swagger paths
        permitAllPaths.add("/swagger-ui/**");

        // Collect custom public endpoints from the host application's properties
        if (!properties.getPublicEndpoints().isEmpty()) {
            permitAllPaths.addAll(properties.getPublicEndpoints());
        }

        http.authorizeHttpRequests(requests -> requests
                        .requestMatchers(permitAllPaths.toArray(new String[0])).permitAll()
                        .anyRequest().authenticated())
                .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class);

        // Enable CORS using properties configuration
        http.cors(cors -> cors.configurationSource(
                request -> {
                    CorsConfiguration config = new CorsConfiguration();
                    if(!properties.getFrontendUrl().isEmpty())
                        config.setAllowedOrigins(List.of(properties.getFrontendUrl()));
                    config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
                    config.setAllowedHeaders(List.of("*"));
                    config.setAllowCredentials(true);
                    return config;
                }));

        return http
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(AbstractHttpConfigurer::disable)
                // Allow iframes for H2 console from same origin
                .headers(headers -> headers.frameOptions(frame -> frame.sameOrigin()))
                .formLogin(AbstractHttpConfigurer::disable) // disable form login
                .httpBasic(AbstractHttpConfigurer::disable) // disable basic auth prompt
                .build();
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    @Bean
    public AuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder());
        return provider;
    }

    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    /**
     * Validates the JWT secret and token expiration properties on application startup.
     */
    @PostConstruct
    public void validateSecurityProperties() {

        String secret = properties.getSecret();
        Duration accessExpiration = properties.getAccessTokenExpiration();
        Duration refreshExpiration = properties.getRefreshTokenExpiration();

        // catch & rethrow funnel for all validation errors to print a large error banner before crashing the app
        try{
            // validate Secret string presence
            if (secret == null || secret.isBlank()) {
                throw new IllegalStateException(
                        "AURTHOR STARTUP FAILED: 'aurthor.security.jwt.secret' cannot be null or empty."
                );
            }
            // validate Base64 formatting and HMAC-SHA256 cryptographic strength
            try {
                byte[] decodedKey = Base64.getDecoder().decode(secret);
                if (decodedKey.length < 32) {
                    throw new IllegalStateException(
                            "AURTHOR STARTUP FAILED: JWT Secret is too weak! " +
                                    "It must be at least 256 bits (32 bytes) when Base64 decoded to securely use HS256."
                    );
                }
            } catch (IllegalArgumentException e) {
                throw new IllegalStateException(
                        "AURTHOR STARTUP FAILED: 'aurthor.security.jwt.secret' must be a valid Base64 encoded string.", e
                );
            }
            // validate Access Token Expiration
            if (accessExpiration.isZero() && accessExpiration.isNegative()) {
                throw new IllegalStateException(
                        "AURTHOR STARTUP FAILED: 'access-token-expiration' must be strictly greater than 0."
                );
            }
            // validate Refresh Token Expiration
            if (refreshExpiration.compareTo(accessExpiration) <= 0) {
                throw new IllegalStateException(
                        "AURTHOR STARTUP FAILED: 'refresh-token-expiration' must be greater than 'access-token-expiration'"
                );
            }
        } catch (IllegalStateException e){
            log.error("""
                    
                    
                    ==============================================================================================
                                                      ⛔ STARTUP ABORTED
                    ==============================================================================================
                    {}
                    ==============================================================================================
                    
                    """, e.getMessage());
            throw e;
        }
    }

    /**
     * Initializes demo users in the database for testing,
     * if the property `aurthor.security.jwt.init-demo-users` is set to true.
     */
    @Bean
    @Transactional
    @ConditionalOnProperty(prefix = "aurthor.security.jwt", name = "init-demo-users", havingValue = "true")
    public CommandLineRunner initUsers(UserRepository userRepository, RoleRepository roleRepository) {
        log.debug("Initializing demo users in the database...");
        return args -> {
            if (!userRepository.existsByUsername("user1") && !userRepository.existsByUsername("admin")) {
                User user1 = User.builder()
                        .username("user1")
                        .password(passwordEncoder().encode("lol123"))
                        .enabled(true)
                        .build();

                User admin = User.builder()
                        .username("admin")
                        .password(passwordEncoder().encode("lol123"))
                        .enabled(true)
                        .build();

                userRepository.saveAll(List.of(user1, admin));

                roleRepository.saveAll(List.of(
                        Role.builder().role("ROLE_USER").user(user1).build(),
                        Role.builder().role("ROLE_ADMIN").user(admin).build()
                ));
                log.debug("Demo users 'user1' and 'admin' with password 'lol123' created successfully.");
            }
        };
    }
}
