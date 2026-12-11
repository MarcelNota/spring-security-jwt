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

    /**
     * Valida e substitui um Refresh Token.
     *
     * Quando o token é válido:
     * 1. Revoga o token anterior.
     * 2. Gera um novo Refresh Token.
     * 3. Mantém a mesma família de tokens.
     * 4. Devolve o utilizador e o novo token.
     *
     * Se o token for inválido, expirado ou reutilizado,
     * devolve Optional.empty().
     */
    @Transactional
    public Optional<RotatedToken> rotateRefreshToken(String rawToken) {

        // Impede o processamento de valores vazios.
        if (rawToken == null || rawToken.isBlank()) {
            return Optional.empty();
        }

        // Calcula o hash para procurar o token na base de dados.
        String tokenHash = hashToken(rawToken);

        Optional<RefreshToken> tokenOptional =
                refreshTokenRepository.findByTokenHash(tokenHash);

        // O token não existe na base de dados.
        if (tokenOptional.isEmpty()) {
            return Optional.empty();
        }

        RefreshToken currentToken = tokenOptional.get();

        Instant now = Instant.now();

        // Detecta a reutilização de um token já revogado.
        // Nesse caso, revoga todos os tokens da mesma família.
        if (currentToken.isRevoked()) {

            for (RefreshToken token :
                    refreshTokenRepository.findAllByFamilyId(
                            currentToken.getFamilyId())) {

                token.revoke(now);
                refreshTokenRepository.save(token);
            }

            return Optional.empty();
        }

        // Um token expirado não pode ser utilizado.
        if (currentToken.isExpired(now)) {

            currentToken.revoke(now);
            refreshTokenRepository.save(currentToken);

            return Optional.empty();
        }

        // Guardamos a referência do utilizador antes de substituir o token.
        AppUser user = currentToken.getUser();

        // A relação com AppUser é LAZY.
        // Acedemos ao email enquanto a transacção está activa,
        // para inicializar o proxy antes de devolver o resultado.
        user.getEmail();

        // O token anterior deixa de poder ser utilizado.
        currentToken.revoke(now);
        refreshTokenRepository.save(currentToken);

        // Criamos um novo token, mantendo a família original.
        String newRawToken = generateRawToken();

        RefreshToken newRefreshToken = new RefreshToken(
                hashToken(newRawToken),
                user,
                currentToken.getFamilyId(),
                now.plus(TOKEN_LIFETIME)
        );

        refreshTokenRepository.save(newRefreshToken);

        // Devolvemos o utilizador e o novo token ao controlador.
        return Optional.of(
                new RotatedToken(user, newRawToken)
        );
    }

    private String generateRawToken() {

        byte[] randomBytes = new byte[32];

        secureRandom.nextBytes(randomBytes);

        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(randomBytes);
    }


    /**
     * Revoga um Refresh Token durante o logout.
     *
     * Procura o token através do seu hash e, caso exista
     * e ainda não esteja revogado, regista a data da revogação.
     *
     * @param rawToken Refresh Token enviado pelo cliente.
     * @return true se o token foi revogado; false caso contrário.
     */
    @Transactional
    public boolean revokeRefreshToken(String rawToken) {

        // Verifica se foi recebido um token válido em termos de formato.
        if (rawToken == null || rawToken.isBlank()) {
            return false;
        }

        // Calcula o hash para pesquisar o token na base de dados.
        String tokenHash = hashToken(rawToken);

        // Procura o registo correspondente ao token apresentado.
        var tokenOptional =
                refreshTokenRepository.findByTokenHash(tokenHash);

        // O token não existe.
        if (tokenOptional.isEmpty()) {
            return false;
        }

        RefreshToken token = tokenOptional.get();

        // Impede uma segunda revogação do mesmo token.
        if (token.isRevoked()) {
            return false;
        }

        // Regista a data em que o token foi revogado.
        token.revoke(Instant.now());

        // Guarda a alteração na base de dados.
        refreshTokenRepository.save(token);

        return true;
    }


    /**
     * Resultado de uma operação de rotação.
     *
     * Transporta o utilizador associado ao token
     * e o novo Refresh Token gerado.
     */
    public record RotatedToken(
            AppUser user,
            String refreshToken
    ) {
    }
}