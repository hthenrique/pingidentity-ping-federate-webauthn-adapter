package io.pingfederate.webauthn.store;

import com.yubico.webauthn.CredentialRepository;
import io.pingfederate.webauthn.model.StoredWebAuthnCredential;

import java.util.List;

/**
 * Contrato de persistencia de credenciais WebAuthn/FIDO2 compativel com o motor Yubico.
 */
public interface WebAuthnCredentialStore extends CredentialRepository {

    /**
     * Verifica se o usuario existe no repositorio de identidades.
     */
    boolean userExists(String username);

    /**
     * Lista todas as credenciais registradas para um usuario.
     */
    List<StoredWebAuthnCredential> getCredentialsByUsername(String username);

    /**
     * Persiste uma nova credencial FIDO2 registrada para o usuario.
     */
    void saveCredential(String username, StoredWebAuthnCredential credential);

    /**
     * Atualiza o contador de assinaturas (protecao contra autenticadores clonados) e timestamp de ultimo uso.
     */
    void updateSignatureCount(String username, String credentialIdBase64Url, long newSignatureCount, long lastUsedAtEpochMs);

    /**
     * Remove todas as credenciais WebAuthn registradas para o usuario.
     */
    void deleteCredentialsByUsername(String username);
}
