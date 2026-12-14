package io.pingfederate.webauthn.adapter;

import com.pingidentity.sdk.AuthnAdapterResponse;
import com.pingidentity.sdk.AuthnAdapterResponse.AUTHN_STATUS;
import com.pingidentity.sdk.IdpAuthenticationAdapterV2;
import com.pingidentity.sdk.template.TemplateRendererUtil;
import com.pingidentity.sdk.template.TemplateRendererUtilException;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserVerificationRequirement;
import io.pingfederate.webauthn.config.WebAuthnAdapterConfig;
import io.pingfederate.webauthn.model.StoredWebAuthnCredential;
import io.pingfederate.webauthn.security.SecurityUtils;
import io.pingfederate.webauthn.service.WebAuthnCeremonyService;
import io.pingfederate.webauthn.service.WebAuthnCeremonyService.AssertionChallenge;
import io.pingfederate.webauthn.service.WebAuthnCeremonyService.RegistrationChallenge;
import io.pingfederate.webauthn.service.WebAuthnCeremonyService.VerifiedAuthnResult;
import io.pingfederate.webauthn.store.InMemoryWebAuthnCredentialStore;
import io.pingfederate.webauthn.store.LdapWebAuthnCredentialStore;
import io.pingfederate.webauthn.store.WebAuthnCredentialStore;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.sourceid.saml20.adapter.AuthnAdapterException;
import org.sourceid.saml20.adapter.conf.Configuration;
import org.sourceid.saml20.adapter.gui.AbstractSelectionFieldDescriptor.OptionValue;
import org.sourceid.saml20.adapter.gui.AdapterConfigurationGuiDescriptor;
import org.sourceid.saml20.adapter.gui.CheckBoxFieldDescriptor;
import org.sourceid.saml20.adapter.gui.LdapDatastoreFieldDescriptor;
import org.sourceid.saml20.adapter.gui.SelectFieldDescriptor;
import org.sourceid.saml20.adapter.gui.TextFieldDescriptor;
import org.sourceid.saml20.adapter.gui.validation.impl.RequiredFieldValidator;
import org.sourceid.saml20.adapter.idp.authn.AuthnPolicy;
import org.sourceid.saml20.adapter.idp.authn.IdpAuthnAdapterDescriptor;
import org.sourceid.saml20.adapter.state.TransactionalStateSupport;
import org.sourceid.util.log.AttributeMap;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Custom IdP Authentication Adapter (WebAuthn / FIDO2 / Passkeys) 100% local para PingFederate.
 *
 * Opera sem dependencia de Ping AIC, PingAM, PingID ou PingOne:
 * - Valida chaves publicas COSE e contadores FIDO2 localmente via Yubico webauthn-server-core.
 * - Persiste credenciais diretamente no PingDirectory via LDAP Data Store do PingFederate.
 * - Suporta fluxos MFA (pos-HTMLFormAdapter / IdentifierFirstAdapter) e Passwordless (Passkeys Discoverable).
 */
public class WebAuthnIdpAdapter implements IdpAuthenticationAdapterV2 {

    private static final Log log = LogFactory.getLog(WebAuthnIdpAdapter.class);

    public static final String ADAPTER_TYPE = "Standalone WebAuthn / FIDO2 IdP Adapter";
    public static final String ADAPTER_VERSION = "1.0.0";
    public static final String DEFAULT_TEMPLATE = "webauthn.authn.template.html";

    // Campos de configuracao na Console Admin / Admin API do PingFederate
    public static final String FIELD_RP_ID = "Relying Party ID (rpId)";
    public static final String FIELD_RP_NAME = "Relying Party Name";
    public static final String FIELD_ALLOWED_ORIGINS = "Allowed Origins";
    public static final String FIELD_LDAP_DATASTORE = "LDAP Data Store";
    public static final String FIELD_BASE_DN = "Base DN";
    public static final String FIELD_USERNAME_ATTR = "Username Attribute";
    public static final String FIELD_CREDENTIAL_ATTR = "WebAuthn Credential Attribute";
    public static final String FIELD_USER_VERIFICATION = "User Verification Requirement";
    public static final String FIELD_RESIDENT_KEY = "Passkey / Resident Key Requirement";
    public static final String FIELD_ALLOW_SELF_REGISTRATION = "Allow Self-Registration on First Login";
    public static final String FIELD_ALLOW_PASSWORDLESS = "Allow Passwordless Passkey Login";
    public static final String FIELD_ALLOW_CREDENTIAL_RESET = "Allow Clear Passkeys Button (Lab/Self-Service Reset)";
    public static final String FIELD_IN_MEMORY_MODE = "Use In-Memory Credential Store (Lab/Testing Only)";
    public static final String FIELD_TEMPLATE_NAME = "HTML Template Name";

    // Atributos de saida do contrato do Adapter
    public static final String ATTR_USERNAME = "username";
    public static final String ATTR_CREDENTIAL_ID = "credentialId";
    public static final String ATTR_AUTHN_METHOD = "authnMethod";
    public static final String ATTR_USER_VERIFIED = "userVerified";

    // Chaves de estado transacional no servidor PingFederate (TransactionalStateSupport)
    private static final String STATE_CSRF_TOKEN = "webauthn.csrfToken";
    private static final String STATE_CEREMONY_TYPE = "webauthn.ceremonyType";
    private static final String STATE_CEREMONY_JSON = "webauthn.ceremonyJson";
    private static final String STATE_LOCKED_USERNAME = "webauthn.lockedUsername";
    private static final String STATE_ACTIVE_USERNAME = "webauthn.activeUsername";

    private static final String CEREMONY_REGISTER = "register";
    private static final String CEREMONY_AUTHENTICATE = "authenticate";
    private static final String CEREMONY_IDENTIFY = "identify";

    // Parametros de formulario POST
    private static final String PARAM_ACTION = "pf.webauthn.action";
    private static final String PARAM_CSRF = "pf.webauthn.csrf";
    private static final String PARAM_USERNAME = "pf.webauthn.username";
    private static final String PARAM_CREDENTIAL_JSON = "pf.webauthn.credential";
    private static final String PARAM_NICKNAME = "pf.webauthn.nickname";

    private volatile IdpAuthnAdapterDescriptor descriptor;
    private volatile WebAuthnAdapterConfig adapterConfig;
    private volatile WebAuthnCeremonyService ceremonyService;
    private final InMemoryWebAuthnCredentialStore sharedInMemoryStore = new InMemoryWebAuthnCredentialStore();

    public WebAuthnIdpAdapter() {
    }

    /**
     * Construtor auxiliar para injecao direta em testes unitarios fora do container PingFederate.
     */
    public WebAuthnIdpAdapter(WebAuthnAdapterConfig config, WebAuthnCeremonyService ceremonyService) {
        this.adapterConfig = config;
        this.ceremonyService = ceremonyService;
    }

    private IdpAuthnAdapterDescriptor buildDescriptor() {
        AdapterConfigurationGuiDescriptor gui = new AdapterConfigurationGuiDescriptor(
                "Autenticacao FIDO2 / WebAuthn / Passkeys 100% local no PingFederate com persistencia em LDAP (PingDirectory), sem dependencia de Ping AIC ou nuvem."
        );

        TextFieldDescriptor rpIdField = new TextFieldDescriptor(
                FIELD_RP_ID,
                "Dominio efetivo do Relying Party WebAuthn (ex.: pf-engine.local). Deve corresponder ao host HTTPS acessado no navegador."
        );
        rpIdField.setDefaultValue("pf-engine.local");
        rpIdField.addValidator(new RequiredFieldValidator());
        gui.addField(rpIdField);

        TextFieldDescriptor rpNameField = new TextFieldDescriptor(
                FIELD_RP_NAME,
                "Nome amigavel exibido pelos autenticadores/navegadores durante o registro da Passkey."
        );
        rpNameField.setDefaultValue("PingFederate");
        rpNameField.addValidator(new RequiredFieldValidator());
        gui.addField(rpNameField);

        TextFieldDescriptor originsField = new TextFieldDescriptor(
                FIELD_ALLOWED_ORIGINS,
                "Origens HTTPS permitidas separadas por virgula (ex.: https://pf-engine.local, https://pf-engine.local:9031)."
        );
        originsField.setDefaultValue("https://pf-engine.local");
        originsField.addValidator(new RequiredFieldValidator());
        gui.addField(originsField);

        LdapDatastoreFieldDescriptor ldapField = new LdapDatastoreFieldDescriptor(
                FIELD_LDAP_DATASTORE,
                "LDAP Data Store configurado no PingFederate (ex.: PingDirectory) onde os perfis e chaves publicas WebAuthn serao lidos e gravados."
        );
        gui.addField(ldapField);

        TextFieldDescriptor baseDnField = new TextFieldDescriptor(
                FIELD_BASE_DN,
                "Base DN para busca de usuarios no diretorio LDAP."
        );
        baseDnField.setDefaultValue("ou=people,dc=example,dc=com");
        baseDnField.addValidator(new RequiredFieldValidator());
        gui.addField(baseDnField);

        TextFieldDescriptor userAttrField = new TextFieldDescriptor(
                FIELD_USERNAME_ATTR,
                "Atributo LDAP identificador de login do usuario (ex.: uid, mail, sAMAccountName)."
        );
        userAttrField.setDefaultValue("uid");
        userAttrField.addValidator(new RequiredFieldValidator());
        gui.addField(userAttrField);

        TextFieldDescriptor credAttrField = new TextFieldDescriptor(
                FIELD_CREDENTIAL_ATTR,
                "Atributo multivalorado LDAP para armazenar as chaves publicas FIDO2. Padrao 'carLicense' funciona out-of-the-box em inetOrgPerson no PingDirectory sem alterar schema (ou use 'labeledURI' / 'webauthnDeviceProfiles')."
        );
        credAttrField.setDefaultValue("carLicense");
        credAttrField.addValidator(new RequiredFieldValidator());
        gui.addField(credAttrField);

        SelectFieldDescriptor uvField = new SelectFieldDescriptor(
                FIELD_USER_VERIFICATION,
                "Exigencia de verificacao local do portador (biometria / PIN do dispositivo).",
                List.of(
                        new OptionValue("Preferred (Recomendado)", "PREFERRED"),
                        new OptionValue("Required (Exigir PIN/Biometria)", "REQUIRED"),
                        new OptionValue("Discouraged", "DISCOURAGED")
                )
        );
        uvField.setDefaultValue("PREFERRED");
        gui.addField(uvField);

        SelectFieldDescriptor rkField = new SelectFieldDescriptor(
                FIELD_RESIDENT_KEY,
                "Politica de criacao de Passkey residente / discoverable no autenticador.",
                List.of(
                        new OptionValue("Preferred (Passkey quando suportado)", "PREFERRED"),
                        new OptionValue("Required (Exigir Passkey Discoverable)", "REQUIRED"),
                        new OptionValue("Discouraged (Security Key tradicional)", "DISCOURAGED")
                )
        );
        rkField.setDefaultValue("PREFERRED");
        gui.addField(rkField);

        CheckBoxFieldDescriptor selfRegField = new CheckBoxFieldDescriptor(
                FIELD_ALLOW_SELF_REGISTRATION,
                "Permite que um usuario autenticado no 1o fator (ou existente no diretorio) registre sua primeira Passkey/YubiKey durante o login."
        );
        selfRegField.setDefaultValue(true);
        gui.addField(selfRegField);

        CheckBoxFieldDescriptor passwordlessField = new CheckBoxFieldDescriptor(
                FIELD_ALLOW_PASSWORDLESS,
                "Habilita login 100% Passwordless com Passkeys Discoverable quando nenhum usuario vier encadeado de um adapter anterior."
        );
        passwordlessField.setDefaultValue(true);
        gui.addField(passwordlessField);

        CheckBoxFieldDescriptor allowResetField = new CheckBoxFieldDescriptor(
                FIELD_ALLOW_CREDENTIAL_RESET,
                "Exibe um botao na tela de autenticacao para limpar as Passkeys do usuario atual e permitir novo registro (recomendado apenas para laboratorio ou quando encadeado apos MFA)."
        );
        allowResetField.setDefaultValue(false);
        gui.addField(allowResetField);

        CheckBoxFieldDescriptor inMemoryField = new CheckBoxFieldDescriptor(
                FIELD_IN_MEMORY_MODE,
                "Armazena credenciais apenas em memoria na JVM (util apenas para testes rapidos em pod unico sem LDAP). Desative em producao."
        );
        inMemoryField.setDefaultValue(false);
        gui.addField(inMemoryField);

        TextFieldDescriptor templateField = new TextFieldDescriptor(
                FIELD_TEMPLATE_NAME,
                "Arquivo de template Velocity em server/default/conf/template/."
        );
        templateField.setDefaultValue(DEFAULT_TEMPLATE);
        templateField.addValidator(new RequiredFieldValidator());
        gui.addField(templateField);

        Set<String> contract = new LinkedHashSet<>(List.of(
                ATTR_USERNAME,
                ATTR_CREDENTIAL_ID,
                ATTR_AUTHN_METHOD,
                ATTR_USER_VERIFIED
        ));

        return new IdpAuthnAdapterDescriptor(
                this,
                ADAPTER_TYPE,
                contract,
                true,
                gui,
                false,
                ADAPTER_VERSION
        );
    }

    @Override
    public IdpAuthnAdapterDescriptor getAdapterDescriptor() {
        if (descriptor == null) {
            synchronized (this) {
                if (descriptor == null) {
                    descriptor = buildDescriptor();
                }
            }
        }
        return descriptor;
    }

    @Override
    public void configure(Configuration configuration) {
        // IMPORTANTE (RP ID / Allowed Origins):
        // O WebAuthn vincula criptograficamente cada passkey ao rpId (dominio HTTPS).
        // Se o IP/host do servidor mudar (ex.: EC2 sem Elastic IP usando sslip.io),
        // estes dois campos (rpId e Allowed Origins) precisam ser atualizados na
        // configuracao do adapter no PingFederate, e passkeys antigas nao funcionarao no novo host.
        String rpId = trimOrDefault(configuration.getFieldValue(FIELD_RP_ID), "pf-engine.local");
        String rpName = trimOrDefault(configuration.getFieldValue(FIELD_RP_NAME), "PingFederate");
        String rawOrigins = trimOrDefault(configuration.getFieldValue(FIELD_ALLOWED_ORIGINS), "https://" + rpId);
        Set<String> origins = Arrays.stream(rawOrigins.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toCollection(LinkedHashSet::new));

        String ldapId = configuration.getFieldValue(FIELD_LDAP_DATASTORE);
        String baseDn = trimOrDefault(configuration.getFieldValue(FIELD_BASE_DN), "ou=people,dc=example,dc=com");
        String userAttr = trimOrDefault(configuration.getFieldValue(FIELD_USERNAME_ATTR), "uid");
        String credAttr = trimOrDefault(configuration.getFieldValue(FIELD_CREDENTIAL_ATTR), "carLicense");

        UserVerificationRequirement uv = parseEnum(
                UserVerificationRequirement.class,
                configuration.getFieldValue(FIELD_USER_VERIFICATION),
                UserVerificationRequirement.PREFERRED
        );
        ResidentKeyRequirement rk = parseEnum(
                ResidentKeyRequirement.class,
                configuration.getFieldValue(FIELD_RESIDENT_KEY),
                ResidentKeyRequirement.PREFERRED
        );

        boolean allowSelfReg = configuration.getBooleanFieldValue(FIELD_ALLOW_SELF_REGISTRATION);
        boolean allowPasswordless = configuration.getBooleanFieldValue(FIELD_ALLOW_PASSWORDLESS);
        boolean allowCredentialReset = configuration.getBooleanFieldValue(FIELD_ALLOW_CREDENTIAL_RESET);
        boolean useInMemory = configuration.getBooleanFieldValue(FIELD_IN_MEMORY_MODE);
        String templateName = trimOrDefault(configuration.getFieldValue(FIELD_TEMPLATE_NAME), DEFAULT_TEMPLATE);

        if (!useInMemory && (ldapId == null || ldapId.isBlank())) {
            log.warn("Nenhum LDAP Data Store selecionado no WebAuthn Adapter; habilitando store em memoria como fallback de laboratorio.");
            useInMemory = true;
        }
        if (useInMemory) {
            log.warn("WebAuthnIdpAdapter executando com InMemoryWebAuthnCredentialStore (isolado por instancia JVM). Configure um LDAP Data Store para clusters multi-pod.");
        }

        WebAuthnAdapterConfig cfg = new WebAuthnAdapterConfig(
                rpId,
                rpName,
                origins,
                ldapId,
                baseDn,
                userAttr,
                credAttr,
                uv,
                rk,
                allowSelfReg,
                allowPasswordless,
                allowCredentialReset,
                useInMemory,
                templateName
        );

        WebAuthnCredentialStore store = useInMemory
                ? sharedInMemoryStore
                : new LdapWebAuthnCredentialStore(cfg);

        this.adapterConfig = cfg;
        this.ceremonyService = new WebAuthnCeremonyService(cfg, store);
    }

    @Override
    public Map<String, Object> getAdapterInfo() {
        return Collections.emptyMap();
    }

    @Override
    public AuthnAdapterResponse lookupAuthN(
            HttpServletRequest req,
            HttpServletResponse resp,
            Map<String, Object> inParameters
    ) throws AuthnAdapterException, IOException {
        AuthnAdapterResponse adapterResponse = new AuthnAdapterResponse();

        String resumePath = (String) inParameters.get(IN_PARAMETER_NAME_RESUME_PATH);
        if (resumePath == null || resumePath.isBlank()) {
            throw new AuthnAdapterException("resumePath ausente na requisicao do PingFederate.");
        }

        TransactionalStateSupport state = new TransactionalStateSupport(resumePath);
        String chainedUsername = extractChainedUsername(inParameters);
        if (chainedUsername != null) {
            state.setAttribute(STATE_LOCKED_USERNAME, chainedUsername, req, resp);
        } else {
            chainedUsername = (String) state.getAttribute(STATE_LOCKED_USERNAME, req, resp);
        }

        if ("POST".equalsIgnoreCase(req.getMethod()) && req.getParameter(PARAM_ACTION) != null) {
            return handlePostBack(req, resp, resumePath, state, chainedUsername, adapterResponse);
        }

        // Requisicao inicial GET (ou entrada pela Authentication Policy)
        return initiateStep(req, resp, resumePath, state, chainedUsername, null, adapterResponse);
    }

    private AuthnAdapterResponse handlePostBack(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String lockedUsername,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        String expectedCsrf = (String) state.getAttribute(STATE_CSRF_TOKEN, req, resp);
        String submittedCsrf = req.getParameter(PARAM_CSRF);
        if (!SecurityUtils.constantTimeEquals(expectedCsrf, submittedCsrf)) {
            log.warn("Falha na validacao de token CSRF no WebAuthnIdpAdapter.");
            return failClose(adapterResponse, "Sessao de autenticacao expirada ou token CSRF invalido.");
        }

        String action = req.getParameter(PARAM_ACTION);
        return switch (action) {
            case "cancel" -> {
                clearTransactionState(state, req, resp);
                yield failClose(adapterResponse, "Autenticacao WebAuthn cancelada pelo usuario.");
            }
            case "submit_username" -> handleUsernameSubmission(req, resp, resumePath, state, lockedUsername, adapterResponse);
            case "start_passkey" -> handleStartDiscoverablePasskey(req, resp, resumePath, state, lockedUsername, adapterResponse);
            case "start_register" -> handleSwitchToRegistration(req, resp, resumePath, state, lockedUsername, adapterResponse);
            case "clear_credentials" -> handleClearCredentials(req, resp, resumePath, state, lockedUsername, adapterResponse);
            case "finish_register" -> handleFinishRegistration(req, resp, resumePath, state, lockedUsername, adapterResponse);
            case "finish_assert" -> handleFinishAssertion(req, resp, resumePath, state, lockedUsername, adapterResponse);
            default -> failClose(adapterResponse, "Acao WebAuthn desconhecida.");
        };
    }

    private AuthnAdapterResponse handleUsernameSubmission(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String lockedUsername,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        String candidate = lockedUsername != null ? lockedUsername : req.getParameter(PARAM_USERNAME);
        if (!SecurityUtils.isValidUsername(candidate)) {
            return renderIdentifyScreen(req, resp, resumePath, state, "Informe um identificador de usuario valido.", adapterResponse);
        }
        String cleanUsername = candidate.trim();
        return initiateStep(req, resp, resumePath, state, cleanUsername, null, adapterResponse);
    }

    private AuthnAdapterResponse handleStartDiscoverablePasskey(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String lockedUsername,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        if (!adapterConfig.isAllowPasswordlessPasskey() && lockedUsername == null) {
            return failClose(adapterResponse, "Modo Passwordless Passkey desabilitado na configuracao do adapter.");
        }
        try {
            Optional<String> userFilter = Optional.ofNullable(lockedUsername);
            AssertionChallenge challenge = ceremonyService.startAssertion(userFilter);
            state.setAttribute(STATE_CEREMONY_TYPE, CEREMONY_AUTHENTICATE, req, resp);
            state.setAttribute(STATE_CEREMONY_JSON, challenge.serverStateJson(), req, resp);
            state.removeAttribute(STATE_ACTIVE_USERNAME, req, resp);

            renderTemplate(req, resp, resumePath, state, CEREMONY_AUTHENTICATE, lockedUsername,
                    challenge.browserCredentialsGetJson(), false, false, null);
            adapterResponse.setAuthnStatus(AUTHN_STATUS.IN_PROGRESS);
            return adapterResponse;
        } catch (Exception e) {
            log.error("Erro ao iniciar cerimonia Passkey Discoverable.", e);
            return failClose(adapterResponse, "Falha ao iniciar autenticacao Passkey.");
        }
    }

    private AuthnAdapterResponse handleSwitchToRegistration(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String lockedUsername,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        // Seguranca: registro de nova chave quando ja possui credenciais exige usuario encadeado autenticado (MFA)
        if (!adapterConfig.isAllowSelfRegistration() || lockedUsername == null) {
            return failClose(adapterResponse, "Registro adicional de chave nao permitido sem autenticacao previa.");
        }
        return startRegistrationStep(req, resp, resumePath, state, lockedUsername, null, adapterResponse);
    }

    private AuthnAdapterResponse handleClearCredentials(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String lockedUsername,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        if (lockedUsername == null && !adapterConfig.isAllowCredentialReset()) {
            return failClose(adapterResponse, "Limpeza de Passkeys nao permitida sem autenticacao previa.");
        }
        String targetUser = lockedUsername != null
                ? lockedUsername
                : (String) state.getAttribute(STATE_ACTIVE_USERNAME, req, resp);
        if (!SecurityUtils.isValidUsername(targetUser)) {
            clearTransactionState(state, req, resp);
            return failClose(adapterResponse, "Usuario invalido para limpeza de Passkeys.");
        }
        try {
            ceremonyService.getCredentialStore().deleteCredentialsByUsername(targetUser);
            if (adapterConfig.isAllowSelfRegistration()) {
                return startRegistrationStep(req, resp, resumePath, state, targetUser, null, adapterResponse);
            }
            return renderIdentifyScreen(req, resp, resumePath, state, "Passkeys removidas com sucesso.", adapterResponse);
        } catch (Exception e) {
            log.error("Erro ao limpar credenciais WebAuthn do usuario.", e);
            return failClose(adapterResponse, "Nao foi possivel limpar as Passkeys do usuario.");
        }
    }

    private AuthnAdapterResponse handleFinishRegistration(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String lockedUsername,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        String ceremonyType = (String) state.getAttribute(STATE_CEREMONY_TYPE, req, resp);
        String serverJson = (String) state.getAttribute(STATE_CEREMONY_JSON, req, resp);
        String activeUser = lockedUsername != null
                ? lockedUsername
                : (String) state.getAttribute(STATE_ACTIVE_USERNAME, req, resp);
        String credentialJson = req.getParameter(PARAM_CREDENTIAL_JSON);
        String nickname = req.getParameter(PARAM_NICKNAME);

        if (!CEREMONY_REGISTER.equals(ceremonyType)
                || serverJson == null
                || !SecurityUtils.isValidUsername(activeUser)
                || !SecurityUtils.isPlausibleWebAuthnJson(credentialJson)) {
            clearTransactionState(state, req, resp);
            return failClose(adapterResponse, "Estado de registro WebAuthn invalido.");
        }

        try {
            VerifiedAuthnResult verified = ceremonyService.finishRegistration(
                    activeUser,
                    serverJson,
                    credentialJson,
                    nickname
            );
            clearTransactionState(state, req, resp);
            log.info("Credencial WebAuthn registrada e validada com sucesso.");
            return buildSuccessResponse(adapterResponse, verified);
        } catch (Exception e) {
            log.warn("Falha na verificacao criptografica de registro WebAuthn.", e);
            return startRegistrationStep(
                    req,
                    resp,
                    resumePath,
                    state,
                    activeUser,
                    "Nao foi possivel validar a chave de seguranca. Verifique o dominio HTTPS (rpId) e tente novamente.",
                    adapterResponse
            );
        }
    }

    private AuthnAdapterResponse handleFinishAssertion(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String lockedUsername,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        String ceremonyType = (String) state.getAttribute(STATE_CEREMONY_TYPE, req, resp);
        String serverJson = (String) state.getAttribute(STATE_CEREMONY_JSON, req, resp);
        String credentialJson = req.getParameter(PARAM_CREDENTIAL_JSON);

        if (!CEREMONY_AUTHENTICATE.equals(ceremonyType)
                || serverJson == null
                || !SecurityUtils.isPlausibleWebAuthnJson(credentialJson)) {
            clearTransactionState(state, req, resp);
            return failClose(adapterResponse, "Estado de autenticacao WebAuthn invalido.");
        }

        try {
            VerifiedAuthnResult verified = ceremonyService.finishAssertion(serverJson, credentialJson);

            // Impede troca de identidade quando encadeado apos um 1o fator (ex.: HTMLFormAdapter)
            if (lockedUsername != null && !lockedUsername.equalsIgnoreCase(verified.username())) {
                log.warn("Divergencia entre usuario encadeado na politica e dono da Passkey apresentada.");
                clearTransactionState(state, req, resp);
                return failClose(adapterResponse, "A Passkey apresentada nao pertence ao usuario autenticado.");
            }

            clearTransactionState(state, req, resp);
            log.info("Autenticacao WebAuthn FIDO2 concluida com sucesso.");
            return buildSuccessResponse(adapterResponse, verified);
        } catch (Exception e) {
            log.warn("Falha na verificacao criptografica de assinatura WebAuthn.", e);
            clearTransactionState(state, req, resp);
            return failClose(adapterResponse, "Falha na verificacao da Passkey / chave de seguranca.");
        }
    }

    private AuthnAdapterResponse initiateStep(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String username,
            String errorMessage,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        if (username == null || username.isBlank()) {
            return renderIdentifyScreen(req, resp, resumePath, state, errorMessage, adapterResponse);
        }

        if (!SecurityUtils.isValidUsername(username)) {
            return failClose(adapterResponse, "Identificador de usuario em formato invalido.");
        }

        try {
            WebAuthnCredentialStore store = ceremonyService.getCredentialStore();
            if (!store.userExists(username)) {
                // Mensagem generica para nao facilitar enumeracao indevida
                return failClose(adapterResponse, "Nao foi possivel iniciar autenticacao para o usuario informado.");
            }

            List<StoredWebAuthnCredential> existingCredentials = store.getCredentialsByUsername(username);
            if (existingCredentials.isEmpty()) {
                if (!adapterConfig.isAllowSelfRegistration()) {
                    return failClose(adapterResponse, "Usuario nao possui chave WebAuthn registrada.");
                }
                return startRegistrationStep(req, resp, resumePath, state, username, errorMessage, adapterResponse);
            }

            AssertionChallenge challenge = ceremonyService.startAssertion(Optional.of(username));
            state.setAttribute(STATE_CEREMONY_TYPE, CEREMONY_AUTHENTICATE, req, resp);
            state.setAttribute(STATE_CEREMONY_JSON, challenge.serverStateJson(), req, resp);
            state.setAttribute(STATE_ACTIVE_USERNAME, username, req, resp);

            boolean hasLockedUser = state.getAttribute(STATE_LOCKED_USERNAME, req, resp) != null;
            boolean canAddAnotherKey = adapterConfig.isAllowSelfRegistration() && hasLockedUser;
            boolean canClearCredentials = hasLockedUser || adapterConfig.isAllowCredentialReset();

            renderTemplate(
                    req,
                    resp,
                    resumePath,
                    state,
                    CEREMONY_AUTHENTICATE,
                    username,
                    challenge.browserCredentialsGetJson(),
                    canAddAnotherKey,
                    canClearCredentials,
                    errorMessage
            );
            adapterResponse.setAuthnStatus(AUTHN_STATUS.IN_PROGRESS);
            return adapterResponse;
        } catch (Exception e) {
            log.error("Erro ao preparar etapa WebAuthn para o usuario.", e);
            return failClose(adapterResponse, "Erro interno ao preparar desafio WebAuthn.");
        }
    }

    private AuthnAdapterResponse startRegistrationStep(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String username,
            String errorMessage,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        try {
            RegistrationChallenge regChallenge = ceremonyService.startRegistration(username);
            state.setAttribute(STATE_CEREMONY_TYPE, CEREMONY_REGISTER, req, resp);
            state.setAttribute(STATE_CEREMONY_JSON, regChallenge.serverStateJson(), req, resp);
            state.setAttribute(STATE_ACTIVE_USERNAME, username, req, resp);

            renderTemplate(
                    req,
                    resp,
                    resumePath,
                    state,
                    CEREMONY_REGISTER,
                    username,
                    regChallenge.browserCredentialsCreateJson(),
                    false,
                    false,
                    errorMessage
            );
            adapterResponse.setAuthnStatus(AUTHN_STATUS.IN_PROGRESS);
            return adapterResponse;
        } catch (Exception e) {
            log.error("Erro ao gerar desafio de registro WebAuthn.", e);
            return failClose(adapterResponse, "Nao foi possivel gerar desafio de registro FIDO2.");
        }
    }

    private AuthnAdapterResponse renderIdentifyScreen(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String errorMessage,
            AuthnAdapterResponse adapterResponse
    ) throws IOException {
        state.setAttribute(STATE_CEREMONY_TYPE, CEREMONY_IDENTIFY, req, resp);
        state.removeAttribute(STATE_CEREMONY_JSON, req, resp);
        renderTemplate(req, resp, resumePath, state, CEREMONY_IDENTIFY, null, "{}", false, false, errorMessage);
        adapterResponse.setAuthnStatus(AUTHN_STATUS.IN_PROGRESS);
        return adapterResponse;
    }

    private void renderTemplate(
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath,
            TransactionalStateSupport state,
            String mode,
            String username,
            String rawWebAuthnOptionsJson,
            boolean canRegisterAdditionalKey,
            boolean canClearCredentials,
            String errorMessage
    ) throws IOException {
        String csrfToken = SecurityUtils.generateRandomToken(32);
        String cspNonce = SecurityUtils.generateRandomToken(24);
        state.setAttribute(STATE_CSRF_TOKEN, csrfToken, req, resp);

        SecurityUtils.applySecurityHeaders(resp, cspNonce);

        Map<String, Object> params = new HashMap<>();
        params.put("resumePath", SecurityUtils.escapeHtml(resumePath));
        params.put("csrfToken", SecurityUtils.escapeHtml(csrfToken));
        params.put("cspNonce", SecurityUtils.escapeHtml(cspNonce));
        params.put("ceremonyMode", SecurityUtils.escapeHtml(mode));
        params.put("rpName", SecurityUtils.escapeHtml(adapterConfig.getRpName()));
        params.put("maskedUsername", SecurityUtils.maskUsernameForDisplay(username));
        params.put("hasUsername", username != null && !username.isBlank());
        params.put("allowPasswordless", adapterConfig.isAllowPasswordlessPasskey());
        params.put("canRegisterAdditionalKey", canRegisterAdditionalKey);
        params.put("canClearCredentials", canClearCredentials);
        params.put("errorMessage", SecurityUtils.escapeHtml(errorMessage));
        params.put("hasError", errorMessage != null && !errorMessage.isBlank());
        params.put("webauthnOptionsJson", SecurityUtils.escapeJsonForScriptTag(rawWebAuthnOptionsJson));

        try {
            TemplateRendererUtil.render(req, resp, adapterConfig.getTemplateName(), params);
        } catch (TemplateRendererUtilException e) {
            throw new IOException("Erro ao renderizar template Velocity WebAuthn: " + adapterConfig.getTemplateName(), e);
        }
    }

    private AuthnAdapterResponse buildSuccessResponse(AuthnAdapterResponse response, VerifiedAuthnResult verified) {
        Map<String, Object> attrs = new HashMap<>();
        attrs.put(ATTR_USERNAME, verified.username());
        attrs.put(ATTR_CREDENTIAL_ID, verified.credentialIdBase64Url());
        attrs.put(ATTR_AUTHN_METHOD, "urn:ietf:params:oauth:amr:hwk");
        attrs.put(ATTR_USER_VERIFIED, Boolean.toString(verified.userVerified()));
        attrs.put(AUTHN_INSTANT_ATTRIBUTE_NAME, Instant.now().toEpochMilli());

        response.setAttributeMap(attrs);
        response.setUsername(verified.username());
        response.setAuthnStatus(AUTHN_STATUS.SUCCESS);
        return response;
    }

    private AuthnAdapterResponse failClose(AuthnAdapterResponse response, String genericUserMessage) {
        response.setAuthnStatus(AUTHN_STATUS.FAILURE);
        response.setErrorMessage(genericUserMessage);
        return response;
    }

    private void clearTransactionState(TransactionalStateSupport state, HttpServletRequest req, HttpServletResponse resp) {
        state.removeAttribute(STATE_CSRF_TOKEN, req, resp);
        state.removeAttribute(STATE_CEREMONY_TYPE, req, resp);
        state.removeAttribute(STATE_CEREMONY_JSON, req, resp);
        state.removeAttribute(STATE_ACTIVE_USERNAME, req, resp);
    }

    @SuppressWarnings("unchecked")
    private String extractChainedUsername(Map<String, Object> inParameters) {
        Object directUser = inParameters.get(IN_PARAMETER_NAME_USERID);
        if (directUser instanceof String s && !s.isBlank()) {
            return s.trim();
        }
        Object chainedObj = inParameters.get(IN_PARAMETER_NAME_CHAINED_ATTRIBUTES);
        if (chainedObj instanceof AttributeMap attrMap) {
            for (String candidateKey : List.of("username", "subject", "uid", "SAML_SUBJECT")) {
                String val = attrMap.getSingleValue(candidateKey);
                if (val != null && !val.isBlank()) {
                    return val.trim();
                }
            }
        } else if (chainedObj instanceof Map<?, ?> rawMap) {
            for (String candidateKey : List.of("username", "subject", "uid", "SAML_SUBJECT")) {
                Object val = rawMap.get(candidateKey);
                if (val instanceof String s && !s.isBlank()) {
                    return s.trim();
                }
            }
        }
        return null;
    }

    @Override
    @Deprecated
    @SuppressWarnings({"rawtypes", "unchecked"})
    public Map lookupAuthN(
            HttpServletRequest req,
            HttpServletResponse resp,
            String partnerSpEntityId,
            AuthnPolicy authnPolicy,
            String resumePath
    ) throws AuthnAdapterException, IOException {
        Map<String, Object> inParams = new HashMap<>();
        inParams.put(IN_PARAMETER_NAME_PARTNER_ENTITYID, partnerSpEntityId);
        inParams.put(IN_PARAMETER_NAME_AUTHN_POLICY, authnPolicy);
        inParams.put(IN_PARAMETER_NAME_RESUME_PATH, resumePath);
        AuthnAdapterResponse result = lookupAuthN(req, resp, inParams);
        return result.getAuthnStatus() == AUTHN_STATUS.SUCCESS ? result.getAttributeMap() : null;
    }

    @Override
    @SuppressWarnings("rawtypes")
    public boolean logoutAuthN(
            Map authnIdentifiers,
            HttpServletRequest req,
            HttpServletResponse resp,
            String resumePath
    ) {
        return true;
    }

    private static String trimOrDefault(String value, String fallback) {
        return (value != null && !value.isBlank()) ? value.trim() : fallback;
    }

    private static <E extends Enum<E>> E parseEnum(Class<E> enumType, String raw, E fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Enum.valueOf(enumType, raw.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return fallback;
        }
    }
}
