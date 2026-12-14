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
     * Contribui para o PingFederate validar a conta antes de iniciar cerimonias WebAuthn nativas.
     *
     * @param username Identificador do usuario (ex.: {@code user.0}) buscado no repositorio.
     * @return {@code true} se o usuario existir e estiver apto a autenticar; {@code false} caso contrario.
     */
    boolean userExists(String username);

    /**
     * Lista todas as credenciais FIDO2 registradas para um usuario.
     * Permite ao PingFederate decidir entre exibir registro de nova passkey ou autenticacao.
     *
     * @param username Identificador do usuario dono das credenciais.
     * @return Lista de {@link StoredWebAuthnCredential} encontradas (vazia se nao houver registros).
     */
    List<StoredWebAuthnCredential> getCredentialsByUsername(String username);

    /**
     * Persiste uma nova credencial FIDO2 registrada para o usuario.
     * Habilita o PingFederate a armazenar chaves publicas COSE sem depender de nuvem externa.
     *
     * @param username Identificador do usuario que registrou a chave.
     * @param credential Objeto {@link StoredWebAuthnCredential} contendo chave publica COSE, credentialId e metadados.
     */
    void saveCredential(String username, StoredWebAuthnCredential credential);

    /**
     * Atualiza o contador de assinaturas (protecao contra autenticadores clonados) e timestamp de ultimo uso.
     * Garante conformidade FIDO2 nas autenticacoes subsequentes executadas pelo PingFederate.
     *
     * @param username Identificador do usuario autenticado.
     * @param credentialIdBase64Url ID da credencial FIDO2 em Base64URL utilizada no login.
     * @param newSignatureCount Novo valor de contador retornado pelo autenticador.
     * @param lastUsedAtEpochMs Timestamp Unix em milissegundos do uso mais recente.
     */
    void updateSignatureCount(String username, String credentialIdBase64Url, long newSignatureCount, long lastUsedAtEpochMs);

    /**
     * Remove todas as credenciais WebAuthn registradas para o usuario.
     * Permite ao adapter resetar passkeys invalidas (ex.: troca de host/rpId) diretamente pelo PingFederate.
     *
     * @param username Identificador do usuario cujas credenciais WebAuthn serao removidas.
     */
    void deleteCredentialsByUsername(String username);
}
