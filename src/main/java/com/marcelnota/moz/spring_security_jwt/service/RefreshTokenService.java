package com.marcelnota.moz.spring_security_jwt.service;

import com.marcelnota.moz.spring_security_jwt.data.entity.AppUser;
import com.marcelnota.moz.spring_security_jwt.data.entity.RefreshToken;
import com.marcelnota.moz.spring_security_jwt.data.repository.RefreshTokenRepository;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import java.util.Optional;

@Service
public class RefreshTokenService {

    private static final Duration TOKEN_LIFETIME =
            Duration.ofDays(7);

    private final RefreshTokenRepository refreshTokenRepository;

    private final SecureRandom secureRandom = new SecureRandom();

    public RefreshTokenService(
            RefreshTokenRepository refreshTokenRepository) {

        this.refreshTokenRepository = refreshTokenRepository;
    }

    @Transactional
    public String createRefreshToken(AppUser user) {

        String rawToken = generateRawToken();

        String tokenHash = hashToken(rawToken);

        RefreshToken refreshToken = new RefreshToken(
                tokenHash,
                user,
                UUID.randomUUID(),
                Instant.now().plus(TOKEN_LIFETIME)
        );

        refreshTokenRepository.save(refreshToken);

        return rawToken;
    }

    private String hashToken(String token) {

        try {
            MessageDigest digest =
                    MessageDigest.getInstance("SHA-256");

            byte[] hash = digest.digest(
                    token.getBytes(StandardCharsets.UTF_8)
            );

            return HexFormat.of().formatHex(hash);

        } catch (NoSuchAlgorithmException exception) {

            throw new IllegalStateException(
                    "SHA-256 algorithm unavailable",
                    exception
            );
        }
    }

    @Transactional
    public Optional<String> rotateRefreshToken(String rawToken) {

        if (rawToken == null || rawToken.isBlank()) {
            return Optional.empty();
        }

        String tokenHash = hashToken(rawToken);

        Optional<RefreshToken> tokenOptional =
                refreshTokenRepository.findByTokenHash(tokenHash);

        if (tokenOptional.isEmpty()) {
            return Optional.empty();
        }

        RefreshToken currentToken = tokenOptional.get();

        Instant now = Instant.now();

        // Caso 1: o token já foi utilizado ou revogado.
        if (currentToken.isRevoked()) {

            for (RefreshToken token :
                    refreshTokenRepository.findAllByFamilyId(
                            currentToken.getFamilyId())) {

                token.revoke(now);
                refreshTokenRepository.save(token);
            }

            return Optional.empty();
        }

        // Caso 2: o token expirou.
        if (currentToken.isExpired(now)) {

            currentToken.revoke(now);
            refreshTokenRepository.save(currentToken);

            return Optional.empty();
        }

        // Caso 3: o token continua válido.
        currentToken.revoke(now);
        refreshTokenRepository.save(currentToken);

        String newRawToken = generateRawToken();

        RefreshToken newRefreshToken = new RefreshToken(
                hashToken(newRawToken),
                currentToken.getUser(),
                currentToken.getFamilyId(),
                now.plus(TOKEN_LIFETIME)
        );

        refreshTokenRepository.save(newRefreshToken);

        return Optional.of(newRawToken);
    }

    private String generateRawToken() {

        byte[] randomBytes = new byte[32];

        secureRandom.nextBytes(randomBytes);

        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);
    }
}