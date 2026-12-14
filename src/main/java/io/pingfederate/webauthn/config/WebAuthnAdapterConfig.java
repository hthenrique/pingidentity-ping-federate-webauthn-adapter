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
