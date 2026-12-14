# PingFederate Standalone WebAuthn / FIDO2 IdP Adapter

Custom IdP Authentication Adapter (`IdpAuthenticationAdapterV2`) para **PingFederate** com suporte nativo a **WebAuthn / FIDO2 / Passkeys** (YubiKey, Touch ID, Windows Hello e autenticadores móveis), **100% standalone e sem dependência de Ping AIC, PingAM, PingID ou PingOne**.

---

## Principais Características

1. **Motor FIDO2 Local (`WebAuthnCeremonyService`)**: executa dentro da própria JVM do PingFederate utilizando `com.yubico:webauthn-server-core` para geração de desafios criptográficos (`challenge`), validação estrita de origem HTTPS (`Allowed Origins`), `rpId`, chaves públicas COSE e contador de assinaturas (`signatureCount`).
2. **Persistência Nativa em LDAP / PingDirectory (`LdapWebAuthnCredentialStore`)**:
   - Reaproveita o **LDAP Data Store** e a cadeia de certificados confiáveis já configurados no PingFederate (`DataSourceAccessor` + `TrustedCAAccessor` — zero credenciais hardcoded).
   - Armazena as chaves públicas em atributo multivalorado padrão de `inetOrgPerson` (padrão `carLicense`, dispensando alterações de schema LDAP; compatível também com `labeledURI` ou atributos customizados).
   - Suporta tanto **MFA (2º fator pós-senha)** quanto **login 100% Passwordless com Passkeys Discoverable**.
3. **Segurança Web Integrada (`webauthn.authn.template.html` + `SecurityUtils`)**:
   - Cabeçalhos `Content-Security-Policy` com `nonce` criptográfico por resposta, proteção anti-clickjacking, validação CSRF em tempo constante via `TransactionalStateSupport` e filtros LDAP parametrizados.

---

## Estrutura do Repositório

```text
pingfederate-webauthn-adapter/
├── libs/                                   # Bibliotecas de compilacao do PingFederate SDK (escopo provided/system)
├── src/main/java/io/pingfederate/webauthn/
│   ├── adapter/WebAuthnIdpAdapter.java     # Implementacao IdpAuthenticationAdapterV2 e descritor de Console
│   ├── config/WebAuthnAdapterConfig.java   # Modelo imutavel de configuracao da instancia
│   ├── model/StoredWebAuthnCredential.java # Estrutura serializavel de metadados publicos COSE
│   ├── security/SecurityUtils.java         # Utilitarios CSRF, CSP Nonce, sanitizacao e escaping HTML/JSON
│   ├── service/WebAuthnCeremonyService.java# Orquestracao de cerimonia de Registro e Assinatura FIDO2
│   └── store/                              # LdapWebAuthnCredentialStore e InMemoryWebAuthnCredentialStore
├── src/main/resources/
│   ├── PF-INF/idp-authn-adapters           # Registro de descoberta do plugin no PingFederate
│   ├── template/
│   │   ├── webauthn.authn.template.html    # Template Velocity da tela WebAuthn
│   │   └── assets/
│   │       ├── css/webauthn.css            # Estilos da tela WebAuthn (/assets/css/webauthn.css)
│   │       └── scripts/webauthn.js         # Logica cliente WebAuthn/FIDO2 (/assets/scripts/webauthn.js)
│   └── language-packs/webauthn-messages.properties
├── src/test/java/io/pingfederate/webauthn/ # Testes unitarios JUnit 5
├── examples/webauthn-idp-adapter.local.json# Exemplo de payload para criacao via Admin REST API
└── scripts/package-kit.sh                  # Script de build Maven e montagem do Integration Kit
```

---

## Onde Fica Cada Parte do WebAuthn no Código

Abaixo está o mapa exato de onde cada peça responsável por fazer o **PingFederate** operar **WebAuthn / FIDO2 / Passkeys** nativamente está implementada:

| Responsabilidade | Arquivo | Métodos / Pontos Principais |
| :--- | :--- | :--- |
| **Descoberta do plugin no PingFederate** | `src/main/resources/PF-INF/idp-authn-adapters` | Registra a classe `io.pingfederate.webauthn.adapter.WebAuthnIdpAdapter` para o PingFederate carregá-la na inicialização. |
| **GUI na Console Admin, contrato e fluxo SSO** | `src/main/java/io/pingfederate/webauthn/adapter/WebAuthnIdpAdapter.java` | `buildDescriptor()` (campos da Console e contrato de saída `username`, `credentialId`, `authnMethod`, `userVerified`), `configure()` (lê `rpId` e `Allowed Origins`), `lookupAuthN()` e `handlePostBack()` (estado transacional `TransactionalStateSupport`, CSRF e ações `submit_username`, `start_passkey`, `start_register`, `clear_credentials`, `finish_register`, `finish_assert`). |
| **Configuração imutável do Adapter** | `src/main/java/io/pingfederate/webauthn/config/WebAuthnAdapterConfig.java` | Armazena `rpId`, `rpName`, `allowedOrigins`, `ldapDatastoreId`, `baseDn`, atributos LDAP e flags (`allowSelfRegistration`, `allowPasswordlessPasskey`, `allowCredentialReset`, `useInMemoryStore`). |
| **Motor criptográfico FIDO2 (Yubico)** | `src/main/java/io/pingfederate/webauthn/service/WebAuthnCeremonyService.java` | Construtor configura `RelyingPartyIdentity` (`rpId`) e `origins` (`Allowed Origins`); `startRegistration()` / `finishRegistration()` validam registro COSE; `startAssertion()` / `finishAssertion()` validam assinatura FIDO2 e `signatureCount`. |
| **Persistência nativa no PingDirectory (LDAP)** | `src/main/java/io/pingfederate/webauthn/store/LdapWebAuthnCredentialStore.java` | `openConnection()` e `buildTrustedSslSocketFactory()` reutilizam `DataSourceAccessor` e `TrustedCAAccessor` do PingFederate; `saveCredential()`, `updateSignatureCount()`, `deleteCredentialsByUsername()`, `lookup()` e `getUsernameForUserHandle()` persistem/buscam no atributo multivalorado (`carLicense`) com prefixo `pf-webauthn:v1:`. |
| **Store em memória (Lab / Testes)** | `src/main/java/io/pingfederate/webauthn/store/InMemoryWebAuthnCredentialStore.java` | Implementa `WebAuthnCredentialStore` em memória (`ConcurrentHashMap`) quando `Use In-Memory Credential Store` está ativo. |
| **Modelo da credencial FIDO2** | `src/main/java/io/pingfederate/webauthn/model/StoredWebAuthnCredential.java` | Serializa/desserializa `credentialIdBase64Url`, `userHandleBase64Url`, `publicKeyCoseBase64Url`, `signatureCount` e metadados. |
| **Segurança Web (CSRF, CSP, XSS, PII)** | `src/main/java/io/pingfederate/webauthn/security/SecurityUtils.java` | `generateRandomToken()`, `constantTimeEquals()`, `applySecurityHeaders()` (CSP com `nonce`), `escapeJsonForScriptTag()` e `isValidUsername()`. |
| **Tela e JavaScript WebAuthn no navegador** | `src/main/resources/template/webauthn.authn.template.html`, `assets/css/webauthn.css` e `assets/scripts/webauthn.js` | Template HTML Velocity separado do CSS e do JS; `webauthn.js` executa `navigator.credentials.create()` (registro) e `navigator.credentials.get()` (login/passkey), além dos botões **Cancelar**, **Registrar Nova Chave** e **Limpar Passkeys Cadastradas**. |
| **Dependências e isolamento de classpath** | `pom.xml` | Declara `com.yubico:webauthn-server-core` (motor FIDO2), `unboundid-ldapsdk`, Jackson e SDKs do PingFederate (`system`/`provided`), além do `maven-shade-plugin` com `relocations` (`io.pingfederate.webauthn.shaded.*`) para evitar conflitos com as bibliotecas internas do PingFederate. |

> **Nota sobre `rpId` e troca de host/IP:** no padrão WebAuthn/FIDO2, toda passkey é vinculada criptograficamente ao `rpId` (domínio HTTPS configurado em `WebAuthnIdpAdapter.configure()` e aplicado em `WebAuthnCeremonyService`). Se o IP/domínio público do servidor mudar, `rpId`, `Allowed Origins`, o Ingress e a `baseUrl` do PingFederate precisam ser atualizados, e passkeys antigas não funcionarão no novo host (use **Limpar Passkeys Cadastradas** ou um IP/domínio fixo).

---

## Build do Integration Kit

Pré-requisitos: **JDK 17+** e **Apache Maven 3.8+**.

```bash
chmod +x ./scripts/package-kit.sh
./scripts/package-kit.sh
```

Artefatos gerados em `./dist/`:
- `dist/kit/deploy/pingfederate-webauthn-adapter-1.0.0.jar` $\rightarrow$ copiar para `<PF_HOME>/server/default/deploy/`
- `dist/kit/template/webauthn.authn.template.html` $\rightarrow$ copiar para `<PF_HOME>/server/default/conf/template/`
- `dist/kit/language-packs/webauthn-messages.properties` $\rightarrow$ copiar para `<PF_HOME>/server/default/conf/language-packs/`
- `dist/pingfederate-webauthn-integration-kit-1.0.0.zip` $\rightarrow$ pacote compactado completo

---

## Instalação Rápida

1. Copie os arquivos de `dist/kit/` para os diretórios correspondentes (`server/default/deploy/`, `server/default/conf/template/` e `server/default/conf/language-packs/`) no nó **Admin** e em todos os nós **Engine** do PingFederate.
2. Reinicie os nós do PingFederate para carregar o descritor `PF-INF/idp-authn-adapters`.
3. Crie uma instância do **`Standalone WebAuthn / FIDO2 IdP Adapter`** em **Authentication $\rightarrow$ Integration $\rightarrow$ IdP Adapters** (ou via REST API em `/pf-admin-api/v1/idp/adapters`), associe-a a uma **Authentication Policy** e execute **Replicate Configuration**.
