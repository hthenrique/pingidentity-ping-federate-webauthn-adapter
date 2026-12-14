package io.pingfederate.webauthn.config;

import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserVerificationRequirement;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Configuracao imutavel da instancia do WebAuthn IdP Adapter carregada da Console/API do PingFederate.
 */
public final class WebAuthnAdapterConfig {

    private final String rpId;
    private final String rpName;
    private final Set<String> allowedOrigins;
    private final String ldapDatastoreId;
    private final String baseDn;
    private final String usernameAttribute;
    private final String credentialAttribute;
    private final UserVerificationRequirement userVerification;
    private final ResidentKeyRequirement residentKeyRequirement;
    private final boolean allowSelfRegistration;
    private final boolean allowPasswordlessPasskey;
    private final boolean allowCredentialReset;
    private final boolean useInMemoryStore;
    private final String templateName;

    /**
     * Constroi o objeto imutavel de configuracao a partir dos campos da Console Admin do PingFederate.
     * Centraliza parametros de rpId, origens HTTPS, LDAP Data Store e politicas FIDO2 do adapter.
     *
     * @param rpId Dominio efetivo do Relying Party WebAuthn (ex.: {@code pf-engine.3.140.14.202.sslip.io}).
     * @param rpName Nome amigavel exibido pelo navegador durante cerimonias de Passkey.
     * @param allowedOrigins Conjunto de origens HTTPS completas autorizadas a chamar a API WebAuthn.
     * @param ldapDatastoreId ID do LDAP Data Store configurado no PingFederate (PingDirectory).
     * @param baseDn Base DN usada para localizar usuarios no diretorio LDAP.
     * @param usernameAttribute Nome do atributo LDAP que representa o login do usuario (ex.: {@code uid}).
     * @param credentialAttribute Atributo LDAP multivalorado que armazena as credenciais WebAuthn (ex.: {@code carLicense}).
     * @param userVerification Politica FIDO2 de verificacao de usuario ({@code PREFERRED}, {@code REQUIRED}, {@code DISCOURAGED}).
     * @param residentKeyRequirement Politica FIDO2 de chave residente/Passkey ({@code PREFERRED}, {@code REQUIRED}, {@code DISCOURAGED}).
     * @param allowSelfRegistration Habilita cadastro automatico de Passkey no primeiro acesso.
     * @param allowPasswordlessPasskey Habilita login direto por Passkey sem digitacao de senha.
     * @param allowCredentialReset Habilita o botao de limpeza de Passkeys na tela de autenticacao.
     * @param useInMemoryStore Quando {@code true}, armazena credenciais apenas em memoria na JVM (laboratorio).
     * @param templateName Nome do arquivo Velocity em {@code conf/template/} renderizado pelo adapter.
     */
    public WebAuthnAdapterConfig(
            String rpId,
            String rpName,
            Set<String> allowedOrigins,
            String ldapDatastoreId,
            String baseDn,
            String usernameAttribute,
            String credentialAttribute,
            UserVerificationRequirement userVerification,
            ResidentKeyRequirement residentKeyRequirement,
            boolean allowSelfRegistration,
            boolean allowPasswordlessPasskey,
            boolean allowCredentialReset,
            boolean useInMemoryStore,
            String templateName
    ) {
        this.rpId = rpId;
        this.rpName = rpName;
        this.allowedOrigins = Collections.unmodifiableSet(new LinkedHashSet<>(allowedOrigins));
        this.ldapDatastoreId = ldapDatastoreId;
        this.baseDn = baseDn;
        this.usernameAttribute = usernameAttribute;
        this.credentialAttribute = credentialAttribute;
        this.userVerification = userVerification;
        this.residentKeyRequirement = residentKeyRequirement;
        this.allowSelfRegistration = allowSelfRegistration;
        this.allowPasswordlessPasskey = allowPasswordlessPasskey;
        this.allowCredentialReset = allowCredentialReset;
        this.useInMemoryStore = useInMemoryStore;
        this.templateName = templateName;
    }

    public String getRpId() {
        return rpId;
    }

    public String getRpName() {
        return rpName;
    }

    public Set<String> getAllowedOrigins() {
        return allowedOrigins;
    }

    public String getLdapDatastoreId() {
        return ldapDatastoreId;
    }

    public String getBaseDn() {
        return baseDn;
    }

    public String getUsernameAttribute() {
        return usernameAttribute;
    }

    public String getCredentialAttribute() {
        return credentialAttribute;
    }

    public UserVerificationRequirement getUserVerification() {
        return userVerification;
    }

    public ResidentKeyRequirement getResidentKeyRequirement() {
        return residentKeyRequirement;
    }

    public boolean isAllowSelfRegistration() {
        return allowSelfRegistration;
    }

    public boolean isAllowPasswordlessPasskey() {
        return allowPasswordlessPasskey;
    }

    public boolean isAllowCredentialReset() {
        return allowCredentialReset;
    }

    public boolean isUseInMemoryStore() {
        return useInMemoryStore;
    }

    public String getTemplateName() {
        return templateName;
    }
}
