package io.pingfederate.webauthn.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorAssertionResponse;
import com.yubico.webauthn.data.AuthenticatorAttestationResponse;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.ClientAssertionExtensionOutputs;
import com.yubico.webauthn.data.ClientRegistrationExtensionOutputs;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.exception.AssertionFailedException;
import com.yubico.webauthn.exception.RegistrationFailedException;
import io.pingfederate.webauthn.config.WebAuthnAdapterConfig;
import io.pingfederate.webauthn.model.StoredWebAuthnCredential;
import io.pingfederate.webauthn.security.SecurityUtils;
import io.pingfederate.webauthn.store.WebAuthnCredentialStore;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Optional;

/**
 * Servico criptografico FIDO2 / WebAuthn baseado no motor oficial Yubico webauthn-server-core.
 * Executa 100% localmente dentro da JVM do PingFederate.
 */
public class WebAuthnCeremonyService {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final WebAuthnAdapterConfig config;
    private final WebAuthnCredentialStore credentialStore;
    private final RelyingParty relyingParty;

    /**
     * Inicializa o motor criptografico RelyingParty da biblioteca Yubico com as configuracoes do PingFederate.
     * Vincula rpId, origens permitidas e o repositorio de credenciais (LDAP ou memoria) para cerimonias locais.
     *
     * @param config Configuracao imutavel do adapter carregada pelo PingFederate.
     * @param credentialStore Repositorio de credenciais (LDAP PingDirectory ou memoria) usado pelo RelyingParty.
     */
    public WebAuthnCeremonyService(WebAuthnAdapterConfig config, WebAuthnCredentialStore credentialStore) {
        this.config = config;
        this.credentialStore = credentialStore;

        // O RelyingPartyIdentity.id (rpId) e origins() definem o dominio exato aceito
        // nas cerimonias FIDO2; divergencias com o host HTTPS do navegador causam falha de validacao.
        RelyingPartyIdentity rpIdentity = RelyingPartyIdentity.builder()
                .id(config.getRpId())
                .name(config.getRpName())
                .build();

        this.relyingParty = RelyingParty.builder()
                .identity(rpIdentity)
                .credentialRepository(credentialStore)
                .origins(config.getAllowedOrigins())
                .allowOriginPort(true)
                .allowOriginSubdomain(false)
                .validateSignatureCounter(true)
                .build();
    }

    /**
     * Retorna o repositorio de credenciais ativo (PingDirectory LDAP ou memoria).
     * Permite ao adapter consultar existencia de usuarios e limpar credenciais quando solicitado.
     *
     * @return Instancia ativa de {@link WebAuthnCredentialStore}.
     */
    public WebAuthnCredentialStore getCredentialStore() {
        return credentialStore;
    }

    /**
     * Inicia uma cerimonia de registro FIDO2 (navigator.credentials.create) para um usuario.
     * Gera o desafio WebAuthn que o PingFederate envia ao navegador para criar uma nova Passkey.
     *
     * @param username Identificador do usuario que registrara a nova credencial.
     * @return {@link RegistrationChallenge} contendo estado de servidor e JSON para {@code navigator.credentials.create()}.
     * @throws JsonProcessingException Se houver erro ao serializar as opcoes de registro.
     */
    public RegistrationChallenge startRegistration(String username) throws JsonProcessingException {
        ByteArray userHandle = credentialStore.getUserHandleForUsername(username)
                .orElseGet(WebAuthnCeremonyService::generateRandomUserHandle);

        UserIdentity userIdentity = UserIdentity.builder()
                .name(username)
                .displayName(username)
                .id(userHandle)
                .build();

        AuthenticatorSelectionCriteria selectionCriteria = AuthenticatorSelectionCriteria.builder()
                .residentKey(config.getResidentKeyRequirement())
                .userVerification(config.getUserVerification())
                .build();

        PublicKeyCredentialCreationOptions creationOptions = relyingParty.startRegistration(
                StartRegistrationOptions.builder()
                        .user(userIdentity)
                        .authenticatorSelection(selectionCriteria)
                        .timeout(120_000L)
                        .build()
        );

        return new RegistrationChallenge(
                username,
                userHandle.getBase64Url(),
                creationOptions.toJson(),
                creationOptions.toCredentialsCreateJson()
        );
    }

    /**
     * Valida a resposta criptografica de registro do navegador e persiste a chave publica COSE.
     * Conclui o cadastro da Passkey localmente no PingDirectory sem depender de servicos externos.
     *
     * @param username Identificador do usuario dono da nova credencial.
     * @param serverCreationOptionsJson JSON das opcoes de criacao salvo no estado transacional do servidor.
     * @param browserCredentialJson JSON da resposta {@code AuthenticatorAttestationResponse} enviada pelo navegador.
     * @param nickname Apelido opcional do dispositivo/chave informado no formulario.
     * @return {@link VerifiedAuthnResult} com os dados da credencial validada e persistida.
     * @throws IOException Se ocorrer erro de parsing nos JSONs de registro.
     * @throws RegistrationFailedException Se a validacao criptografica FIDO2 falhar (rpId, origin, challenge ou atestado).
     */
    public VerifiedAuthnResult finishRegistration(
            String username,
            String serverCreationOptionsJson,
            String browserCredentialJson,
            String nickname
    ) throws IOException, RegistrationFailedException {
        PublicKeyCredentialCreationOptions requestOptions =
                PublicKeyCredentialCreationOptions.fromJson(serverCreationOptionsJson);

        PublicKeyCredential<AuthenticatorAttestationResponse, ClientRegistrationExtensionOutputs> pkc =
                PublicKeyCredential.parseRegistrationResponseJson(browserCredentialJson);

        RegistrationResult result = relyingParty.finishRegistration(
                FinishRegistrationOptions.builder()
                        .request(requestOptions)
                        .response(pkc)
                        .build()
        );

        long now = System.currentTimeMillis();
        boolean discoverable = result.isDiscoverable().orElse(false);

        StoredWebAuthnCredential stored = new StoredWebAuthnCredential(
                result.getKeyId().getId().getBase64Url(),
                requestOptions.getUser().getId().getBase64Url(),
                result.getPublicKeyCose().getBase64Url(),
                result.getSignatureCount(),
                discoverable,
                result.isUserVerified(),
                SecurityUtils.sanitizeDeviceNickname(nickname),
                now,
                now
        );

        credentialStore.saveCredential(username, stored);

        return new VerifiedAuthnResult(
                username,
                stored.getCredentialIdBase64Url(),
                result.isUserVerified(),
                true
        );
    }

    /**
     * Inicia uma cerimonia de autenticacao FIDO2 (navigator.credentials.get).
     * Se username for nulo/vazio, inicia fluxo 100% Passwordless via Passkey Discoverable no PingFederate.
     *
     * @param usernameOpt {@link Optional} com o username alvo; se vazio, inicia fluxo discoverable sem usuario previo.
     * @return {@link AssertionChallenge} contendo estado do servidor e JSON para {@code navigator.credentials.get()}.
     * @throws JsonProcessingException Se houver erro ao serializar as opcoes de assercao.
     */
    public AssertionChallenge startAssertion(Optional<String> usernameOpt) throws JsonProcessingException {
        StartAssertionOptions.StartAssertionOptionsBuilder builder = StartAssertionOptions.builder()
                .userVerification(config.getUserVerification())
                .timeout(120_000L);

        usernameOpt.filter(u -> !u.isBlank()).ifPresent(builder::username);

        AssertionRequest assertionRequest = relyingParty.startAssertion(builder.build());
        return new AssertionChallenge(
                usernameOpt.orElse(null),
                assertionRequest.toJson(),
                assertionRequest.toCredentialsGetJson()
        );
    }

    /**
     * Valida a assinatura FIDO2, verifica o contador contra clonagem e atualiza o repositorio.
     * Fornece ao PingFederate a prova criptografica de autenticacao para emitir tokens/sessoes.
     *
     * @param serverAssertionRequestJson JSON do desafio de assercao salvo no estado transacional do servidor.
     * @param browserAssertionJson JSON da resposta {@code AuthenticatorAssertionResponse} enviada pelo navegador.
     * @return {@link VerifiedAuthnResult} com username autenticado, credentialId e status de verificacao.
     * @throws IOException Se ocorrer erro de parsing nos JSONs de assercao.
     * @throws AssertionFailedException Se a assinatura, origem, rpId, desafio ou signatureCount for invalido.
     */
    public VerifiedAuthnResult finishAssertion(
            String serverAssertionRequestJson,
            String browserAssertionJson
    ) throws IOException, AssertionFailedException {
        AssertionRequest assertionRequest = AssertionRequest.fromJson(serverAssertionRequestJson);

        PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> pkc =
                PublicKeyCredential.parseAssertionResponseJson(browserAssertionJson);

        AssertionResult result = relyingParty.finishAssertion(
                FinishAssertionOptions.builder()
                        .request(assertionRequest)
                        .response(pkc)
                        .build()
        );

        if (!result.isSuccess()) {
            throw new AssertionFailedException("Assinatura WebAuthn invalida.");
        }

        String authenticatedUser = result.getUsername();
        String credentialIdB64 = result.getCredential().getCredentialId().getBase64Url();

        credentialStore.updateSignatureCount(
                authenticatedUser,
                credentialIdB64,
                result.getSignatureCount(),
                System.currentTimeMillis()
        );

        return new VerifiedAuthnResult(
                authenticatedUser,
                credentialIdB64,
                result.isUserVerified(),
                false
        );
    }

    /**
     * Gera um userHandle aleatorio de 32 bytes em conformidade com a especificacao WebAuthn (sem PII).
     * Permite identificar o usuario nas passkeys discoverable armazenadas pelo PingFederate.
     *
     * @return {@link ByteArray} aleatorio de 32 bytes.
     */
    private static ByteArray generateRandomUserHandle() {
        byte[] handle = new byte[32];
        SECURE_RANDOM.nextBytes(handle);
        return new ByteArray(handle);
    }

    public record RegistrationChallenge(
            String username,
            String userHandleBase64Url,
            String serverStateJson,
            String browserCredentialsCreateJson
    ) {
    }

    public record AssertionChallenge(
            String username,
            String serverStateJson,
            String browserCredentialsGetJson
    ) {
    }

    public record VerifiedAuthnResult(
            String username,
            String credentialIdBase64Url,
            boolean userVerified,
            boolean newlyRegistered
    ) {
    }
}
