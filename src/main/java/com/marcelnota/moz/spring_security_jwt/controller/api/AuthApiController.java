package com.marcelnota.moz.spring_security_jwt.controller.api;

import com.marcelnota.moz.spring_security_jwt.data.entity.AppUser;
import com.marcelnota.moz.spring_security_jwt.dto.auth.LoginRequest;
import com.marcelnota.moz.spring_security_jwt.dto.auth.LoginResponse;
import com.marcelnota.moz.spring_security_jwt.dto.auth.RefreshTokenRequest;
import com.marcelnota.moz.spring_security_jwt.security.CustomUserDetailsService;
import com.marcelnota.moz.spring_security_jwt.security.jwt.JwtService;
import com.marcelnota.moz.spring_security_jwt.service.RefreshTokenService;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.annotation.*;

import java.util.Locale;
import java.util.Map;

import com.marcelnota.moz.spring_security_jwt.data.repository.AppUserRepository;

/**
 * Controlador responsável pelos endpoints de autenticação da API REST.
 *
 * Disponibiliza:
 * 1. Login através de email e palavra-passe.
 * 2. Renovação dos tokens através de Refresh Token.
 *
 * Coordena os serviços de autenticação e geração de tokens,
 * não sendo responsável pela implementação dessas operações.
 */
@RestController
@RequestMapping("/api/auth")
public class AuthApiController {

    // Permite pesquisar e recuperar a entidade AppUser na base de dados.
    private final AppUserRepository appUserRepository;

    // Responsável por autenticar as credenciais do utilizador.
    private final AuthenticationManager authenticationManager;

    // Responsável pela geração dos Access Tokens JWT.
    private final JwtService jwtService;

    // Responsável pela criação, validação e rotação dos Refresh Tokens.
    private final RefreshTokenService refreshTokenService;

    // Carrega os dados do utilizador e as respectivas authorities.
    private final CustomUserDetailsService customUserDetailsService;

    /**
     * Injecção das dependências através do construtor.
     *
     * O Spring fornece automaticamente as implementações
     * dos serviços e componentes necessários ao controlador.
     */
    public AuthApiController(
            AuthenticationManager authenticationManager,
            JwtService jwtService,
            RefreshTokenService refreshTokenService,
            CustomUserDetailsService customUserDetailsService,
            AppUserRepository appUserRepository) {

        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.customUserDetailsService = customUserDetailsService;
        this.appUserRepository = appUserRepository;
    }

    /**
     * Endpoint de login.
     *
     * Recebe email e palavra-passe, autentica o utilizador
     * e devolve um Access Token e um Refresh Token.
     */
    @PostMapping("/login")
    public ResponseEntity<?> login(
            @RequestBody LoginRequest request) {

        // Verifica se os campos obrigatórios foram enviados.
        if (request == null
                || request.email() == null
                || request.email().isBlank()
                || request.password() == null
                || request.password().isBlank()) {

            return ResponseEntity.badRequest()
                    .body(Map.of(
                            "message",
                            "Email and password are required."
                    ));
        }

        try {

            // Prepara as credenciais que serão autenticadas.
            // Normalizamos o email para evitar diferenças entre maiúsculas
            // e minúsculas durante o processo de autenticação.
            var authenticationRequest =
                    new UsernamePasswordAuthenticationToken(
                            request.email().trim().toLowerCase(Locale.ROOT),
                            request.password()
                    );

            // O AuthenticationManager verifica as credenciais
            // utilizando a configuração do Spring Security.
            var authentication =
                    authenticationManager.authenticate(authenticationRequest);

            // 1. Gera o Access Token JWT.
            String accessToken =
                    jwtService.generateToken(authentication);

            // 2. Recuperar o email do utilizador autenticado.
            // O principal é um UserDetails do Spring Security,
            // não a nossa entidade AppUser.
            String email = authentication.getName();

            // 3. Procurar a entidade AppUser através do repositório.
            AppUser user = appUserRepository.findByEmail(email)
                    .orElseThrow(() -> new IllegalStateException(
                            "Authenticated user was not found in database."
                    ));

            // 4. Cria o Refresh Token e guarda o seu hash na base de dados.
            String refreshToken =
                    refreshTokenService.createRefreshToken(user);

            // 5. Devolve os dois tokens ao cliente.
            return ResponseEntity.ok(
                    new LoginResponse(
                            accessToken,
                            "Bearer",
                            refreshToken
                    )
            );

        } catch (AuthenticationException exception) {

            // Credenciais incorrectas ou utilizador não autenticado.
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of(
                            "message",
                            "Invalid email or password."
                    ));
        }
    }

    /**
     * Endpoint de renovação dos tokens.
     *
     * Recebe um Refresh Token válido, solicita a sua rotação
     * e gera um novo Access Token para o mesmo utilizador.
     *
     * Permite renovar a autenticação sem solicitar novamente
     * o email e a palavra-passe.
     */
    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(
            @RequestBody RefreshTokenRequest request) {

        // 1. Verifica se o pedido contém um Refresh Token.
        if (request == null
                || request.refreshToken() == null
                || request.refreshToken().isBlank()) {

            return ResponseEntity.badRequest()
                    .body(Map.of(
                            "message",
                            "Refresh token is required."
                    ));
        }

        // 2. Solicita a validação e rotação do Refresh Token.
        var rotatedTokenOptional =
                refreshTokenService.rotateRefreshToken(
                        request.refreshToken()
                );

        // 3. Rejeita tokens inexistentes, expirados ou revogados.
        if (rotatedTokenOptional.isEmpty()) {

            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of(
                            "message",
                            "Invalid or expired refresh token."
                    ));
        }

        // 4. Recupera o resultado da rotação.
        // Contém o utilizador associado e o novo Refresh Token.
        var rotatedToken = rotatedTokenOptional.get();

        // 5. Carrega os dados do utilizador e as suas permissões.
        // Reutilizamos o serviço responsável por carregar utilizadores
        // para o contexto de segurança do Spring.
        var userDetails =
                customUserDetailsService.loadUserByUsername(
                        rotatedToken.user().getEmail()
                );

        // 6. Cria um novo contexto de autenticação.
        // Não precisamos de solicitar novamente a palavra-passe,
        // porque o Refresh Token já foi validado.
        var authentication =
                new UsernamePasswordAuthenticationToken(
                        userDetails,
                        null,
                        userDetails.getAuthorities()
                );

        // 7. Gera um novo Access Token JWT.
        String accessToken =
                jwtService.generateToken(authentication);

        // 8. Devolve o novo par de tokens ao cliente.
        return ResponseEntity.ok(
                new LoginResponse(
                        accessToken,
                        "Bearer",
                        rotatedToken.refreshToken()
                )
        );
    }



    /**
     * Endpoint de logout da API REST.
     *
     * Recebe o Refresh Token do cliente e solicita
     * ao RefreshTokenService a sua revogação.
     *
     * Depois da revogação, o token deixa de poder
     * ser utilizado para renovar a autenticação.
     */
    @PostMapping("/logout")
    public ResponseEntity<?> logout(
            @RequestBody RefreshTokenRequest request) {

        // 1. Verificar se o pedido contém um Refresh Token.
        if (request == null
                || request.refreshToken() == null
                || request.refreshToken().isBlank()) {

            return ResponseEntity.badRequest()
                    .body(Map.of(
                            "message",
                            "Refresh token is required."
                    ));
        }

        // 2. Solicitar ao serviço a revogação do token.
        boolean revoked = refreshTokenService.revokeRefreshToken(
                request.refreshToken()
        );

        // 3. Verificar se o token foi efectivamente revogado.
        if (!revoked) {

            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of(
                            "message",
                            "Invalid or already revoked refresh token."
                    ));
        }

        // 4. Confirmar que o logout foi realizado.
        return ResponseEntity.ok(
                Map.of("message", "Logout completed successfully.")
        );
    }
}