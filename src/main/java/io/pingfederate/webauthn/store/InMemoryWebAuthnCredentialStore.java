package io.pingfederate.webauthn.store;

import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.PublicKeyCredentialType;
import com.yubico.webauthn.data.exception.Base64UrlException;
import io.pingfederate.webauthn.model.StoredWebAuthnCredential;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Repositorio WebAuthn em memoria (thread-safe) para testes unitarios e validacoes isoladas em no unico.
 */
public class InMemoryWebAuthnCredentialStore implements WebAuthnCredentialStore {

    private final Map<String, CopyOnWriteArrayList<StoredWebAuthnCredential>> credentialsByUser = new ConcurrentHashMap<>();

    /**
     * Considera valido qualquer username nao vazio no modo em memoria (laboratorio).
     * Permite testar fluxos WebAuthn no PingFederate sem depender de um LDAP configurado.
     *
     * @param username Identificador do usuario informado na tela ou politica encadeada.
     * @return {@code true} quando {@code username} nao for nulo nem vazio.
     */
    @Override
    public boolean userExists(String username) {
        return username != null && !username.isBlank();
    }

    /**
     * Retorna uma copia das credenciais em memoria associadas ao usuario.
     * Fornece ao motor WebAuthn do adapter a lista de chaves permitidas durante o login.
     *
     * @param username Identificador do usuario consultado.
     * @return Lista imutavel/copia das credenciais registradas em memoria para o usuario.
     */
    @Override
    public List<StoredWebAuthnCredential> getCredentialsByUsername(String username) {
        if (username == null) {
            return Collections.emptyList();
        }
        List<StoredWebAuthnCredential> list = credentialsByUser.get(username);
        return list == null ? Collections.emptyList() : new ArrayList<>(list);
    }

    /**
     * Salva ou substitui uma credencial FIDO2 em memoria para o usuario.
     * Permite concluir o auto-registro WebAuthn dentro do PingFederate em ambientes sem LDAP.
     *
     * @param username Identificador do usuario dono da credencial.
     * @param credential Credencial FIDO2 com chave publica COSE e metadados a persistir.
     */
    @Override
    public void saveCredential(String username, StoredWebAuthnCredential credential) {
        CopyOnWriteArrayList<StoredWebAuthnCredential> list =
                credentialsByUser.computeIfAbsent(username, k -> new CopyOnWriteArrayList<>());
        list.removeIf(existing -> existing.getCredentialIdBase64Url().equals(credential.getCredentialIdBase64Url()));
        list.add(credential);
    }

    /**
     * Atualiza o signatureCount e o timestamp de ultimo uso da credencial em memoria.
     * Mantem a protecao anti-clonagem FIDO2 ativa mesmo no modo em memoria.
     *
     * @param username Identificador do usuario autenticado.
     * @param credentialIdBase64Url ID da credencial em Base64URL.
     * @param newSignatureCount Novo contador de assinatura validado pelo RelyingParty.
     * @param lastUsedAtEpochMs Timestamp Unix (ms) da autenticacao bem-sucedida.
     */
    @Override
    public void updateSignatureCount(String username, String credentialIdBase64Url, long newSignatureCount, long lastUsedAtEpochMs) {
        List<StoredWebAuthnCredential> list = credentialsByUser.get(username);
        if (list == null) {
            return;
        }
        for (StoredWebAuthnCredential cred : list) {
            if (cred.getCredentialIdBase64Url().equals(credentialIdBase64Url)) {
                cred.setSignatureCount(newSignatureCount);
                cred.setLastUsedAtEpochMs(lastUsedAtEpochMs);
            }
        }
    }

    /**
     * Remove todas as credenciais em memoria vinculadas ao usuario.
     * Suporta o botao de limpeza/reset de passkeys do adapter no modo em memoria.
     *
     * @param username Identificador do usuario cujas credenciais serao removidas.
     */
    @Override
    public void deleteCredentialsByUsername(String username) {
        if (username != null) {
            credentialsByUser.remove(username);
        }
    }

    /**
     * Converte as credenciais do usuario em descritores FIDO2 para o navegador.
     * Usado pelo motor Yubico no PingFederate para preencher excludeCredentials/allowCredentials.
     *
     * @param username Identificador do usuario.
     * @return Conjunto de {@link PublicKeyCredentialDescriptor} validos para o usuario.
     */
    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        Set<PublicKeyCredentialDescriptor> descriptors = new LinkedHashSet<>();
        for (StoredWebAuthnCredential cred : getCredentialsByUsername(username)) {
            try {
                descriptors.add(PublicKeyCredentialDescriptor.builder()
                        .id(ByteArray.fromBase64Url(cred.getCredentialIdBase64Url()))
                        .type(PublicKeyCredentialType.PUBLIC_KEY)
                        .build());
            } catch (Base64UrlException ignored) {
                // Ignora registro malformado
            }
        }
        return descriptors;
    }

    /**
     * Obtem o userHandle Base64URL associado ao usuario a partir de suas credenciais.
     * Garante que novas passkeys no PingFederate reutilizem o mesmo identificador FIDO2 de usuario.
     *
     * @param username Identificador do usuario.
     * @return {@link Optional} contendo o {@link ByteArray} do userHandle, ou vazio se nao houver chaves.
     */
    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        for (StoredWebAuthnCredential cred : getCredentialsByUsername(username)) {
            try {
                return Optional.of(ByteArray.fromBase64Url(cred.getUserHandleBase64Url()));
            } catch (Base64UrlException ignored) {
                // Continua buscando
            }
        }
        return Optional.empty();
    }

    /**
     * Resolve o username do PingFederate a partir do userHandle retornado em login passwordless.
     * Essencial para o suporte nativo a Passkeys Discoverable sem digitacao previa de usuario.
     *
     * @param userHandle Identificador opaco FIDO2 ({@code user.id}) enviado pelo autenticador.
     * @return {@link Optional} com o username correspondente, ou vazio se nao encontrado.
     */
    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        String target = userHandle.getBase64Url();
        for (Map.Entry<String, CopyOnWriteArrayList<StoredWebAuthnCredential>> entry : credentialsByUser.entrySet()) {
            for (StoredWebAuthnCredential cred : entry.getValue()) {
                if (target.equals(cred.getUserHandleBase64Url())) {
                    return Optional.of(entry.getKey());
                }
            }
        }
        return Optional.empty();
    }

    /**
     * Localiza uma credencial registrada pelo par (credentialId, userHandle).
     * Utilizado pelo RelyingParty do Yubico para verificar a assinatura na etapa final do PingFederate.
     *
     * @param credentialId ID da credencial WebAuthn apresentada pelo navegador.
     * @param userHandle Identificador FIDO2 do usuario associado a credencial.
     * @return {@link Optional} com a {@link RegisteredCredential} pronta para verificacao criptografica.
     */
    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        String credIdB64 = credentialId.getBase64Url();
        String userHandleB64 = userHandle.getBase64Url();
        for (CopyOnWriteArrayList<StoredWebAuthnCredential> list : credentialsByUser.values()) {
            for (StoredWebAuthnCredential cred : list) {
                if (credIdB64.equals(cred.getCredentialIdBase64Url())
                        && userHandleB64.equals(cred.getUserHandleBase64Url())) {
                    return toRegisteredCredential(cred);
                }
            }
        }
        return Optional.empty();
    }

    /**
     * Busca todas as credenciais correspondentes a um credentialId em memoria.
     * Necessario para o contrato CredentialRepository usado na validacao FIDO2 pelo PingFederate.
     *
     * @param credentialId ID da credencial FIDO2 buscada.
     * @return Conjunto de {@link RegisteredCredential} correspondentes ao ID informado.
     */
    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        String credIdB64 = credentialId.getBase64Url();
        Set<RegisteredCredential> matches = new LinkedHashSet<>();
        for (CopyOnWriteArrayList<StoredWebAuthnCredential> list : credentialsByUser.values()) {
            for (StoredWebAuthnCredential cred : list) {
                if (credIdB64.equals(cred.getCredentialIdBase64Url())) {
                    toRegisteredCredential(cred).ifPresent(matches::add);
                }
            }
        }
        return matches;
    }

    static Optional<RegisteredCredential> toRegisteredCredential(StoredWebAuthnCredential cred) {
        try {
            return Optional.of(RegisteredCredential.builder()
                    .credentialId(ByteArray.fromBase64Url(cred.getCredentialIdBase64Url()))
                    .userHandle(ByteArray.fromBase64Url(cred.getUserHandleBase64Url()))
                    .publicKeyCose(ByteArray.fromBase64Url(cred.getPublicKeyCoseBase64Url()))
                    .signatureCount(cred.getSignatureCount())
                    .build());
        } catch (Base64UrlException e) {
            return Optional.empty();
        }
    }
}
