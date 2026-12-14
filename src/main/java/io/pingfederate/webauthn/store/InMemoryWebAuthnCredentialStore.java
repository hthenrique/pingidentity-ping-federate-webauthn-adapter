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

    @Override
    public boolean userExists(String username) {
        return username != null && !username.isBlank();
    }

    @Override
    public List<StoredWebAuthnCredential> getCredentialsByUsername(String username) {
        if (username == null) {
            return Collections.emptyList();
        }
        List<StoredWebAuthnCredential> list = credentialsByUser.get(username);
        return list == null ? Collections.emptyList() : new ArrayList<>(list);
    }

    @Override
    public void saveCredential(String username, StoredWebAuthnCredential credential) {
        CopyOnWriteArrayList<StoredWebAuthnCredential> list =
                credentialsByUser.computeIfAbsent(username, k -> new CopyOnWriteArrayList<>());
        list.removeIf(existing -> existing.getCredentialIdBase64Url().equals(credential.getCredentialIdBase64Url()));
        list.add(credential);
    }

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

    @Override
    public void deleteCredentialsByUsername(String username) {
        if (username != null) {
            credentialsByUser.remove(username);
        }
    }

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
