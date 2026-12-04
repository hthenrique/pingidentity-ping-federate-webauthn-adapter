# PingFederate Standalone WebAuthn / FIDO2 IdP Adapter

Custom IdP Authentication Adapter (`IdpAuthenticationAdapterV2`) para **PingFederate** com suporte nativo a **WebAuthn / FIDO2 / Passkeys** (YubiKey, Touch ID, Windows Hello e autenticadores móveis), **100% standalone e sem dependência de Ping AIC, PingAM, PingID ou PingOne**.

> 📘 **Documentação Completa:** consulte [`TUTORIAL-WEBAUTHN-ADAPTER.md`](./TUTORIAL-WEBAUTHN-ADAPTER.md) para detalhes da arquitetura interna, diretórios de instalação no PingFederate e passo a passo de configuração na Console Web e via REST API.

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
│   ├── template/webauthn.authn.template.html
│   └── language-packs/webauthn-messages.properties
├── src/test/java/io/pingfederate/webauthn/ # Testes unitarios JUnit 5
├── examples/webauthn-idp-adapter.local.json# Exemplo de payload para criacao via Admin REST API
├── scripts/package-kit.sh                  # Script de build Maven e montagem do Integration Kit
└── TUTORIAL-WEBAUTHN-ADAPTER.md            # Guia completo de arquitetura, instalacao e configuracao
```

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

Para instruções passo a passo detalhadas, veja [`TUTORIAL-WEBAUTHN-ADAPTER.md`](./TUTORIAL-WEBAUTHN-ADAPTER.md).
