package io.pingfederate.webauthn.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

/**
 * Representa uma credencial publica FIDO2 / WebAuthn registrada para um usuario.
 * Apenas material publico e metadados de contador sao armazenados (nunca chaves privadas).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public class StoredWebAuthnCredential {

    private String credentialIdBase64Url;
    private String userHandleBase64Url;
    private String publicKeyCoseBase64Url;
    private long signatureCount;
    private boolean discoverable;
    private boolean userVerified;
    private String nickname;
    private long createdAtEpochMs;
    private long lastUsedAtEpochMs;

    /**
     * Construtor padrao exigido pelo Jackson para desserializar credenciais armazenadas no LDAP.
     * Permite ao adapter reconstruir chaves publicas FIDO2 persistidas no PingDirectory.
     */
    public StoredWebAuthnCredential() {
    }

    /**
     * Cria um registro completo de credencial publica WebAuthn/FIDO2 apos registro bem-sucedido.
     * Encapsula chave COSE, contador e metadados para persistencia local no PingFederate.
     *
     * @param credentialIdBase64Url Identificador unico da credencial FIDO2 em Base64URL.
     * @param userHandleBase64Url Identificador opaco do usuario (userHandle) em Base64URL.
     * @param publicKeyCoseBase64Url Chave publica COSE codificada em Base64URL.
     * @param signatureCount Contador inicial de assinaturas reportado pelo autenticador.
     * @param discoverable Indica se a credencial e uma Passkey residente (Discoverable Credential).
     * @param userVerified Indica se houve verificacao local do usuario (biometria/PIN) no registro.
     * @param nickname Apelido amigavel do dispositivo/chave informado pelo usuario.
     * @param createdAtEpochMs Timestamp Unix (ms) da criacao da credencial.
     * @param lastUsedAtEpochMs Timestamp Unix (ms) da ultima utilizacao da credencial.
     */
    public StoredWebAuthnCredential(
            String credentialIdBase64Url,
            String userHandleBase64Url,
            String publicKeyCoseBase64Url,
            long signatureCount,
            boolean discoverable,
            boolean userVerified,
            String nickname,
            long createdAtEpochMs,
            long lastUsedAtEpochMs
    ) {
        this.credentialIdBase64Url = credentialIdBase64Url;
        this.userHandleBase64Url = userHandleBase64Url;
        this.publicKeyCoseBase64Url = publicKeyCoseBase64Url;
        this.signatureCount = signatureCount;
        this.discoverable = discoverable;
        this.userVerified = userVerified;
        this.nickname = nickname;
        this.createdAtEpochMs = createdAtEpochMs;
        this.lastUsedAtEpochMs = lastUsedAtEpochMs;
    }

    public String getCredentialIdBase64Url() {
        return credentialIdBase64Url;
    }

    public void setCredentialIdBase64Url(String credentialIdBase64Url) {
        this.credentialIdBase64Url = credentialIdBase64Url;
    }

    public String getUserHandleBase64Url() {
        return userHandleBase64Url;
    }

    public void setUserHandleBase64Url(String userHandleBase64Url) {
        this.userHandleBase64Url = userHandleBase64Url;
    }

    public String getPublicKeyCoseBase64Url() {
        return publicKeyCoseBase64Url;
    }

    public void setPublicKeyCoseBase64Url(String publicKeyCoseBase64Url) {
        this.publicKeyCoseBase64Url = publicKeyCoseBase64Url;
    }

    public long getSignatureCount() {
        return signatureCount;
    }

    public void setSignatureCount(long signatureCount) {
        this.signatureCount = signatureCount;
    }

    public boolean isDiscoverable() {
        return discoverable;
    }

    public void setDiscoverable(boolean discoverable) {
        this.discoverable = discoverable;
    }

    public boolean isUserVerified() {
        return userVerified;
    }

    public void setUserVerified(boolean userVerified) {
        this.userVerified = userVerified;
    }

    public String getNickname() {
        return nickname;
    }

    public void setNickname(String nickname) {
        this.nickname = nickname;
    }

    public long getCreatedAtEpochMs() {
        return createdAtEpochMs;
    }

    public void setCreatedAtEpochMs(long createdAtEpochMs) {
        this.createdAtEpochMs = createdAtEpochMs;
    }

    public long getLastUsedAtEpochMs() {
        return lastUsedAtEpochMs;
    }

    public void setLastUsedAtEpochMs(long lastUsedAtEpochMs) {
        this.lastUsedAtEpochMs = lastUsedAtEpochMs;
    }
}
