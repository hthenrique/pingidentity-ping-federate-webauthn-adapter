package io.pingfederate.webauthn.store;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.pingidentity.access.DataSourceAccessor;
import com.pingidentity.access.TrustedCAAccessor;
import com.unboundid.ldap.sdk.Filter;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPConnectionOptions;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.Modification;
import com.unboundid.ldap.sdk.ModificationType;
import com.unboundid.ldap.sdk.ModifyRequest;
import com.unboundid.ldap.sdk.SearchRequest;
import com.unboundid.ldap.sdk.SearchResult;
import com.unboundid.ldap.sdk.SearchResultEntry;
import com.unboundid.ldap.sdk.SearchScope;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.PublicKeyCredentialType;
import com.yubico.webauthn.data.exception.Base64UrlException;
import io.pingfederate.webauthn.config.WebAuthnAdapterConfig;
import io.pingfederate.webauthn.model.StoredWebAuthnCredential;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.sourceid.saml20.domain.datasource.info.LdapInfo;

import javax.net.SocketFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.net.URI;
import java.security.KeyStore;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Repositorio WebAuthn integrado diretamente ao PingDirectory (ou qualquer LDAP configurado no PingFederate).
 *
 * - Reutiliza credenciais e CAs confiaveis do DataSourceAccessor/TrustedCAAccessor do PingFederate (zero segredos hardcoded).
 * - Usa exclusivamente Filter.createEqualityFilter / Filter.createSubInitialFilter / Filter.createSubstringFilter
 *   do UnboundID LDAP SDK para eliminar qualquer risco de LDAP Injection.
 * - Formato indexavel no atributo multivalorado:
 *     pf-webauthn:v1:<userHandleBase64Url>:<credentialIdBase64Url>:<json>
 */
public class LdapWebAuthnCredentialStore implements WebAuthnCredentialStore {

    private static final Log log = LogFactory.getLog(LdapWebAuthnCredentialStore.class);
    static final String RECORD_PREFIX = "pf-webauthn:v1:";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final WebAuthnAdapterConfig config;

    public LdapWebAuthnCredentialStore(WebAuthnAdapterConfig config) {
        this.config = config;
    }

    @Override
    public boolean userExists(String username) {
        if (username == null || username.isBlank()) {
            return false;
        }
        try (LDAPConnection conn = openConnection()) {
            return findUserEntryByUsername(conn, username).isPresent();
        } catch (Exception e) {
            log.error("Erro ao consultar existencia do usuario no LDAP Data Store.", e);
            throw new IllegalStateException("Falha de comunicacao com o diretorio LDAP.", e);
        }
    }

    @Override
    public List<StoredWebAuthnCredential> getCredentialsByUsername(String username) {
        if (username == null || username.isBlank()) {
            return Collections.emptyList();
        }
        try (LDAPConnection conn = openConnection()) {
            Optional<SearchResultEntry> entryOpt = findUserEntryByUsername(conn, username);
            if (entryOpt.isEmpty()) {
                return Collections.emptyList();
            }
            return parseCredentialsFromEntry(entryOpt.get());
        } catch (Exception e) {
            log.error("Erro ao carregar credenciais WebAuthn do diretorio LDAP.", e);
            throw new IllegalStateException("Falha ao consultar credenciais WebAuthn no LDAP.", e);
        }
    }

    @Override
    public void saveCredential(String username, StoredWebAuthnCredential credential) {
        String encodedValue = encodeRecord(credential);
        try (LDAPConnection conn = openConnection()) {
            SearchResultEntry entry = findUserEntryByUsername(conn, username)
                    .orElseThrow(() -> new IllegalStateException("Usuario nao localizado no PingDirectory para gravar Passkey."));

            List<Modification> mods = new ArrayList<>();
            String[] existingValues = entry.getAttributeValues(config.getCredentialAttribute());
            if (existingValues != null) {
                String credToken = ":" + credential.getCredentialIdBase64Url() + ":";
                for (String raw : existingValues) {
                    if (raw != null && raw.startsWith(RECORD_PREFIX) && raw.contains(credToken)) {
                        mods.add(new Modification(ModificationType.DELETE, config.getCredentialAttribute(), raw));
                    }
                }
            }
            mods.add(new Modification(ModificationType.ADD, config.getCredentialAttribute(), encodedValue));
            conn.modify(new ModifyRequest(entry.getDN(), mods));
        } catch (Exception e) {
            log.error("Erro ao persistir nova credencial WebAuthn no PingDirectory.", e);
            throw new IllegalStateException("Nao foi possivel salvar a credencial WebAuthn no diretorio.", e);
        }
    }

    @Override
    public void updateSignatureCount(String username, String credentialIdBase64Url, long newSignatureCount, long lastUsedAtEpochMs) {
        try (LDAPConnection conn = openConnection()) {
            Optional<SearchResultEntry> entryOpt = findUserEntryByUsername(conn, username);
            if (entryOpt.isEmpty()) {
                return;
            }
            SearchResultEntry entry = entryOpt.get();
            String[] rawValues = entry.getAttributeValues(config.getCredentialAttribute());
            if (rawValues == null) {
                return;
            }
            String credMarker = ":" + credentialIdBase64Url + ":";
            for (String raw : rawValues) {
                if (raw != null && raw.startsWith(RECORD_PREFIX) && raw.contains(credMarker)) {
                    Optional<StoredWebAuthnCredential> parsedOpt = decodeRecord(raw);
                    if (parsedOpt.isPresent()) {
                        StoredWebAuthnCredential updated = parsedOpt.get();
                        updated.setSignatureCount(newSignatureCount);
                        updated.setLastUsedAtEpochMs(lastUsedAtEpochMs);
                        String newRaw = encodeRecord(updated);
                        if (!raw.equals(newRaw)) {
                            List<Modification> mods = List.of(
                                    new Modification(ModificationType.DELETE, config.getCredentialAttribute(), raw),
                                    new Modification(ModificationType.ADD, config.getCredentialAttribute(), newRaw)
                            );
                            conn.modify(new ModifyRequest(entry.getDN(), mods));
                        }
                        return;
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Nao foi possivel atualizar o signatureCount WebAuthn no LDAP.", e);
        }
    }

    @Override
    public void deleteCredentialsByUsername(String username) {
        if (username == null || username.isBlank()) {
            return;
        }
        try (LDAPConnection conn = openConnection()) {
            Optional<SearchResultEntry> entryOpt = findUserEntryByUsername(conn, username);
            if (entryOpt.isEmpty()) {
                return;
            }
            SearchResultEntry entry = entryOpt.get();
            String[] existingValues = entry.getAttributeValues(config.getCredentialAttribute());
            if (existingValues == null) {
                return;
            }
            List<Modification> mods = new ArrayList<>();
            for (String raw : existingValues) {
                if (raw != null && raw.startsWith(RECORD_PREFIX)) {
                    mods.add(new Modification(ModificationType.DELETE, config.getCredentialAttribute(), raw));
                }
            }
            if (!mods.isEmpty()) {
                conn.modify(new ModifyRequest(entry.getDN(), mods));
                log.info("Credenciais WebAuthn removidas do LDAP para o usuario (" + mods.size() + " registro(s)).");
            }
        } catch (Exception e) {
            log.error("Erro ao limpar credenciais WebAuthn do usuario no PingDirectory.", e);
            throw new IllegalStateException("Nao foi possivel limpar as credenciais WebAuthn no diretorio.", e);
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
                // Ignora registro corrompido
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
                // Continua
            }
        }
        return Optional.empty();
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        String subInitial = RECORD_PREFIX + userHandle.getBase64Url() + ":";
        Filter safeFilter = Filter.createSubInitialFilter(config.getCredentialAttribute(), subInitial);
        try (LDAPConnection conn = openConnection()) {
            SearchRequest req = new SearchRequest(
                    config.getBaseDn(),
                    SearchScope.SUB,
                    safeFilter,
                    config.getUsernameAttribute()
            );
            req.setSizeLimit(2);
            SearchResult result = conn.search(req);
            if (result.getEntryCount() == 1) {
                String foundUsername = result.getSearchEntries().get(0).getAttributeValue(config.getUsernameAttribute());
                return Optional.ofNullable(foundUsername);
            }
            return Optional.empty();
        } catch (Exception e) {
            log.error("Erro ao resolver userHandle para username no LDAP.", e);
            return Optional.empty();
        }
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        String prefix = RECORD_PREFIX + userHandle.getBase64Url() + ":" + credentialId.getBase64Url() + ":";
        Filter safeFilter = Filter.createSubInitialFilter(config.getCredentialAttribute(), prefix);
        try (LDAPConnection conn = openConnection()) {
            SearchRequest req = new SearchRequest(
                    config.getBaseDn(),
                    SearchScope.SUB,
                    safeFilter,
                    config.getCredentialAttribute()
            );
            req.setSizeLimit(2);
            SearchResult result = conn.search(req);
            for (SearchResultEntry entry : result.getSearchEntries()) {
                for (StoredWebAuthnCredential cred : parseCredentialsFromEntry(entry)) {
                    if (credentialId.getBase64Url().equals(cred.getCredentialIdBase64Url())
                            && userHandle.getBase64Url().equals(cred.getUserHandleBase64Url())) {
                        return InMemoryWebAuthnCredentialStore.toRegisteredCredential(cred);
                    }
                }
            }
            return Optional.empty();
        } catch (Exception e) {
            log.error("Erro no lookup de credencial WebAuthn no LDAP.", e);
            return Optional.empty();
        }
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        Filter safeFilter = Filter.createSubstringFilter(
                config.getCredentialAttribute(),
                RECORD_PREFIX,
                new String[]{":" + credentialId.getBase64Url() + ":"},
                null
        );
        Set<RegisteredCredential> matches = new LinkedHashSet<>();
        try (LDAPConnection conn = openConnection()) {
            SearchRequest req = new SearchRequest(
                    config.getBaseDn(),
                    SearchScope.SUB,
                    safeFilter,
                    config.getCredentialAttribute()
            );
            req.setSizeLimit(10);
            SearchResult result = conn.search(req);
            for (SearchResultEntry entry : result.getSearchEntries()) {
                for (StoredWebAuthnCredential cred : parseCredentialsFromEntry(entry)) {
                    if (credentialId.getBase64Url().equals(cred.getCredentialIdBase64Url())) {
                        InMemoryWebAuthnCredentialStore.toRegisteredCredential(cred).ifPresent(matches::add);
                    }
                }
            }
        } catch (Exception e) {
            log.error("Erro no lookupAll de credenciais WebAuthn no LDAP.", e);
        }
        return matches;
    }

    private Optional<SearchResultEntry> findUserEntryByUsername(LDAPConnection conn, String username) throws LDAPException {
        Filter safeEqualityFilter = Filter.createEqualityFilter(config.getUsernameAttribute(), username);
        SearchRequest request = new SearchRequest(
                config.getBaseDn(),
                SearchScope.SUB,
                safeEqualityFilter,
                config.getUsernameAttribute(),
                config.getCredentialAttribute()
        );
        request.setSizeLimit(2);
        SearchResult result = conn.search(request);
        if (result.getEntryCount() == 1) {
            return Optional.of(result.getSearchEntries().get(0));
        }
        return Optional.empty();
    }

    private List<StoredWebAuthnCredential> parseCredentialsFromEntry(SearchResultEntry entry) {
        String[] rawValues = entry.getAttributeValues(config.getCredentialAttribute());
        if (rawValues == null || rawValues.length == 0) {
            return Collections.emptyList();
        }
        List<StoredWebAuthnCredential> credentials = new ArrayList<>();
        for (String raw : rawValues) {
            decodeRecord(raw).ifPresent(credentials::add);
        }
        return credentials;
    }

    static String encodeRecord(StoredWebAuthnCredential credential) {
        try {
            String json = MAPPER.writeValueAsString(credential);
            return RECORD_PREFIX
                    + credential.getUserHandleBase64Url() + ":"
                    + credential.getCredentialIdBase64Url() + ":"
                    + json;
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Erro ao serializar credencial WebAuthn.", e);
        }
    }

    static Optional<StoredWebAuthnCredential> decodeRecord(String raw) {
        if (raw == null || !raw.startsWith(RECORD_PREFIX)) {
            return Optional.empty();
        }
        String remainder = raw.substring(RECORD_PREFIX.length());
        int firstColon = remainder.indexOf(':');
        if (firstColon <= 0) {
            return Optional.empty();
        }
        int secondColon = remainder.indexOf(':', firstColon + 1);
        if (secondColon <= firstColon + 1) {
            return Optional.empty();
        }
        String jsonPart = remainder.substring(secondColon + 1);
        try {
            return Optional.of(MAPPER.readValue(jsonPart, StoredWebAuthnCredential.class));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private LDAPConnection openConnection() throws Exception {
        LdapInfo ldapInfo = new DataSourceAccessor().getLdapInfo(config.getLdapDatastoreId());
        if (ldapInfo == null) {
            throw new IllegalStateException("LDAP Data Store nao encontrado no PingFederate: " + config.getLdapDatastoreId());
        }

        HostAndPort endpoint = extractHostAndPort(ldapInfo);
        LDAPConnectionOptions options = new LDAPConnectionOptions();
        options.setConnectTimeoutMillis(ldapInfo.getConnTimeoutMillis() > 0 ? ldapInfo.getConnTimeoutMillis() : 5_000);
        options.setResponseTimeoutMillis(ldapInfo.getReadTimeoutMillis() > 0 ? ldapInfo.getReadTimeoutMillis() : 5_000);
        options.setFollowReferrals(false);

        LDAPConnection connection;
        if (endpoint.useSsl()) {
            SocketFactory sslSocketFactory = buildTrustedSslSocketFactory();
            connection = new LDAPConnection(sslSocketFactory, options, endpoint.host(), endpoint.port());
        } else {
            connection = new LDAPConnection(options, endpoint.host(), endpoint.port());
        }

        String bindDn = ldapInfo.getPrincipal();
        String bindPassword = ldapInfo.getCredentials();
        if (bindDn != null && !bindDn.isBlank() && bindPassword != null) {
            connection.bind(bindDn, bindPassword);
        }
        return connection;
    }

    private SocketFactory buildTrustedSslSocketFactory() throws Exception {
        KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
        trustStore.load(null, null);

        Set<TrustAnchor> anchors = new TrustedCAAccessor().getAllTrustAnchors();
        int idx = 0;
        if (anchors != null) {
            for (TrustAnchor anchor : anchors) {
                X509Certificate cert = anchor.getTrustedCert();
                if (cert != null) {
                    trustStore.setCertificateEntry("pf-ca-" + (idx++), cert);
                }
            }
        }

        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trustStore);

        SSLContext sslContext = SSLContext.getInstance("TLSv1.3");
        sslContext.init(null, tmf.getTrustManagers(), null);
        return sslContext.getSocketFactory();
    }

    static HostAndPort extractHostAndPort(LdapInfo ldapInfo) {
        return parseEndpointStrings(ldapInfo.isUseSSL(), ldapInfo.getHost(), ldapInfo.getServerUrl());
    }

    static HostAndPort parseEndpointStrings(boolean ssl, String rawHost, String serverUrl) {
        String effective = (rawHost != null && !rawHost.isBlank()) ? rawHost : serverUrl;
        if (effective == null || effective.isBlank()) {
            throw new IllegalStateException("Host vazio no LDAP Data Store do PingFederate.");
        }

        String firstToken = effective.trim().split("[\\s,]+")[0];
        if (firstToken.startsWith("ldaps://") || firstToken.startsWith("ldap://")) {
            URI uri = URI.create(firstToken);
            boolean uriSsl = "ldaps".equalsIgnoreCase(uri.getScheme());
            int defaultPort = uriSsl ? 636 : 389;
            return new HostAndPort(uri.getHost(), uri.getPort() > 0 ? uri.getPort() : defaultPort, uriSsl);
        }

        int colonIdx = firstToken.lastIndexOf(':');
        if (colonIdx > 0 && colonIdx < firstToken.length() - 1) {
            String host = firstToken.substring(0, colonIdx);
            int port = Integer.parseInt(firstToken.substring(colonIdx + 1));
            return new HostAndPort(host, port, ssl);
        }

        return new HostAndPort(firstToken, ssl ? 636 : 389, ssl);
    }

    record HostAndPort(String host, int port, boolean useSsl) {
    }
}
