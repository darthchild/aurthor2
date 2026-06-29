package com.darthchild.aurthor.starter.repo;

import com.darthchild.aurthor.starter.model.RefreshToken;
import com.darthchild.aurthor.starter.model.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    Optional<RefreshToken> findByToken(String token);

    Optional<RefreshToken> findByUser(User user);

    void deleteByUser(User user);

    void deleteByToken(String token);
}