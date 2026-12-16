# Standalone WebAuthn / FIDO2 IdP Adapter (PingFederate)

> **Repositório Bitbucket:** `[INSERIR_LINK_DO_BITBUCKET_AQUI]`

| Propriedade | Valor |
| :--- | :--- |
| **Tipo do Adapter** | `Standalone WebAuthn / FIDO2 IdP Adapter` (`IdpAuthenticationAdapterV2`) |
| **Classe Principal** | `io.pingfederate.webauthn.adapter.WebAuthnIdpAdapter` |
| **Versão** | `1.0.0` |
| **Runtime / Build** | Java 17+, Apache Maven 3.8+, PingFederate SDK `2506` (12.x+) |
| **Motor FIDO2** | `com.yubico:webauthn-server-core` (`2.5.4`) |
| **Persistência** | LDAP / PingDirectory (`unboundid-ldapsdk` `7.0.1`) ou Memória (apenas Lab) |

---

## 1. Visão Geral

O **Standalone WebAuthn / FIDO2 IdP Adapter** é um adapter de autenticação customizado para o **PingFederate** que habilita autenticação nativa via **WebAuthn / FIDO2 / Passkeys** (YubiKey, Touch ID, Windows Hello e autenticadores móveis).

O adapter opera **100% de forma local (standalone)** dentro da própria JVM do PingFederate, **sem dependência de serviços externos ou em nuvem** (como Ping AIC, PingAM, PingID ou PingOne).

### Principais Características

* **Motor FIDO2 Local:** Executa a geração de desafios criptográficos (`challenge`), validação estrita de `rpId` e origem HTTPS (`Allowed Origins`), verificação de chaves públicas COSE/CBOR e validação de contador de assinaturas (`signatureCount`) diretamente na JVM do PingFederate.
* **Persistência Nativa em LDAP / PingDirectory:**
  * Reaproveita o **LDAP Data Store** e a cadeia de certificados confiáveis já configurados no PingFederate (`DataSourceAccessor` e `TrustedCAAccessor`), sem credenciais hardcoded.
  * Armazena as credenciais em um atributo multivalorado padrão de `inetOrgPerson` (padrão `carLicense`, dispensando alterações de schema LDAP; compatível também com `labeledURI` ou atributos customizados).
  * Utiliza o formato indexável `pf-webauthn:v1:<userHandleBase64Url>:<credentialIdBase64Url>:<json>`.
* **Suporte a MFA e Passwordless:** Funciona tanto como **2º fator (MFA)** encadeado após outro adapter (ex.: HTML Form ou Identifier First) quanto em modo **100% Passwordless** com Passkeys Discoverable.
* **Segurança Web Integrada:** Aplica cabeçalhos `Content-Security-Policy` com `nonce` criptográfico por resposta, proteção anti-clickjacking, validação de token CSRF em tempo constante (`TransactionalStateSupport`), sanitização de entradas e filtros LDAP parametrizados (proteção contra LDAP Injection).
* **Isolamento de Classpath:** Empacotado via `maven-shade-plugin` com relocação de pacotes (`io.pingfederate.webauthn.shaded.*`) para evitar conflitos de versão com bibliotecas internas do PingFederate (Jackson, Guava, CBOR, UnboundID e HttpClient5).

---

## 2. Arquitetura e Componentes

```mermaid
flowchart LR
    Browser["Navegador / Autenticador FIDO2<br/>(Passkey, Touch ID, YubiKey, Windows Hello)"]
    PF["PingFederate Engine<br/>WebAuthnIdpAdapter + TransactionalStateSupport"]
    Service["WebAuthnCeremonyService<br/>(Yubico webauthn-server-core)"]
    Store["LdapWebAuthnCredentialStore<br/>(DataSourceAccessor + TrustedCAAccessor)"]
    LDAP["PingDirectory / LDAP"]

    Browser <-->|"HTTPS (HTML/JS navigator.credentials)"| PF
    PF <-->|"Desafios e Verificação COSE"| Service
    Service <-->|"Leitura / Gravação de Passkeys"| Store
    Store <-->|"LDAP/LDAPS (UnboundID SDK)"| LDAP
```

| Componente | Responsabilidade | Arquivo Principal |
| :--- | :--- | :--- |
| **Descoberta do Plugin** | Registra o adapter no SPI do PingFederate na inicialização. | `src/main/resources/PF-INF/idp-authn-adapters` |
| **Adapter & Fluxo SSO** | Define GUI na Console Admin, contrato de saída, gerencia estado transacional (`lookupAuthN`) e trata postbacks (`handlePostBack`). | `WebAuthnIdpAdapter.java` |
| **Configuração** | Modelo imutável com os parâmetros da instância do adapter. | `WebAuthnAdapterConfig.java` |
| **Motor FIDO2** | Orquestra `startRegistration`, `finishRegistration`, `startAssertion` e `finishAssertion`. | `WebAuthnCeremonyService.java` |
| **Persistência LDAP** | Lê, salva, atualiza `signatureCount` e remove credenciais no diretório LDAP configurado. | `LdapWebAuthnCredentialStore.java` |
| **Store em Memória** | Armazena credenciais em `ConcurrentHashMap` quando o modo de laboratório está ativo. | `InMemoryWebAuthnCredentialStore.java` |
| **Segurança Web** | Geração de token CSRF, comparação em tempo constante, CSP `nonce` e sanitização. | `SecurityUtils.java` |
| **Interface Web** | Template Velocity e scripts cliente (`navigator.credentials.create` / `get`). | `webauthn.authn.template.html`, `webauthn.js`, `webauthn.css` |

---

## 3. Como Funciona

O ciclo de autenticação é controlado pelo método `lookupAuthN()` do `WebAuthnIdpAdapter`, utilizando `TransactionalStateSupport` para manter o estado da cerimônia WebAuthn no servidor (desafio gerado, tipo de cerimônia, usuário ativo e token CSRF).

### 3.1. Modos de Operação

1. **Modo MFA (2º Fator após Adapter Anterior):**
   * O adapter recebe o identificador do usuário encadeado pela Authentication Policy (`chainedUsername`).
   * Se o usuário **já possui** credencial cadastrada no LDAP, inicia automaticamente a cerimônia de autenticação (`navigator.credentials.get()`).
   * Se o usuário **não possui** credencial e `Allow Self-Registration on First Login` estiver habilitado, inicia a cerimônia de registro da primeira Passkey/chave (`navigator.credentials.create()`).
2. **Modo Passwordless (Sem 1º Fator Prévio):**
   * Quando não há usuário encadeado:
     * Se `Allow Passwordless Passkey Login` estiver habilitado, o usuário pode autenticar diretamente via **Passkey Discoverable** (`start_passkey`), sem digitar username.
     * Também é possível informar o username (`submit_username`) para buscar credenciais existentes ou iniciar o auto-registro (caso permitido).

### 3.2. Ações de Postback (`POST`)

Todas as requisições `POST` validam o token CSRF (`pf.webauthn.csrf`) em tempo constante antes de executar qualquer ação (`pf.webauthn.action`):

| Ação | Descrição |
| :--- | :--- |
| `submit_username` | Valida o username informado no fluxo standalone e direciona para autenticação ou registro. |
| `start_passkey` | Inicia cerimônia de asserção FIDO2 para Passkey Discoverable (ou filtrada para o usuário encadeado). |
| `start_register` | Alterna um usuário já autenticado no 1º fator (MFA) para a tela de registro de uma chave adicional. |
| `finish_register` | Valida a resposta `AuthenticatorAttestationResponse` do navegador, salva a chave pública COSE no store e conclui com `AUTHN_STATUS.SUCCESS`. |
| `finish_assert` | Valida a assinatura `AuthenticatorAssertionResponse`, verifica e atualiza o `signatureCount` e conclui com `AUTHN_STATUS.SUCCESS`. |
| `clear_credentials` | Remove as passkeys do usuário atual no store e redireciona para novo registro (requer autenticação prévia ou flag `Allow Clear Passkeys Button` habilitada). |
| `cancel` | Limpa o estado transacional e retorna `AUTHN_STATUS.FAILURE`. |

---

## 4. Parâmetros de Configuração (Console Admin)

| Campo | Padrão | Descrição |
| :--- | :--- | :--- |
| **Relying Party ID (rpId)** | `pf-engine.local` | Domínio efetivo do Relying Party WebAuthn. Deve corresponder ao host HTTPS acessado pelo navegador. |
| **Relying Party Name** | `PingFederate` | Nome amigável exibido pelo navegador/autenticador durante o registro da Passkey. |
| **Allowed Origins** | `https://pf-engine.local` | Origens HTTPS permitidas separadas por vírgula (ex.: `https://pf-engine.local, https://pf-engine.local:9031`). |
| **LDAP Data Store** | *(selecionável)* | Data Store LDAP configurado no PingFederate onde as chaves públicas serão lidas e gravadas. |
| **Base DN** | `ou=people,dc=example,dc=com` | Base DN para busca dos usuários no diretório LDAP. |
| **Username Attribute** | `uid` | Atributo LDAP identificador do login do usuário (ex.: `uid`, `mail`, `sAMAccountName`). |
| **WebAuthn Credential Attribute** | `carLicense` | Atributo multivalorado LDAP para armazenar as chaves FIDO2 (padrão `carLicense` funciona out-of-the-box em `inetOrgPerson`). |
| **User Verification Requirement** | `PREFERRED` | Exigência de verificação local (biometria/PIN): `PREFERRED`, `REQUIRED` ou `DISCOURAGED`. |
| **Passkey / Resident Key Requirement** | `PREFERRED` | Política de criação de Passkey residente/discoverable: `PREFERRED`, `REQUIRED` ou `DISCOURAGED`. |
| **Allow Self-Registration on First Login** | `true` | Permite que o usuário registre sua primeira Passkey/chave durante o login. |
| **Allow Passwordless Passkey Login** | `true` | Habilita login 100% Passwordless com Passkeys Discoverable quando não há usuário encadeado. |
| **Allow Clear Passkeys Button (Lab/Self-Service Reset)** | `false` | Exibe botão para limpar as Passkeys do usuário atual (recomendado apenas para laboratório ou após MFA). |
| **Use In-Memory Credential Store (Lab/Testing Only)** | `false` | Armazena credenciais apenas em memória na JVM (somente para testes em pod único; **desativar em produção**). |
| **HTML Template Name** | `webauthn.authn.template.html` | Nome do template Velocity em `server/default/conf/template/`. |

---

## 5. Contrato de Atributos (Output Contract)

Ao concluir a autenticação com sucesso (`AUTHN_STATUS.SUCCESS`), o adapter retorna os seguintes atributos para uso nas Authentication Policies e Mappings do PingFederate:

| Atributo | Descrição |
| :--- | :--- |
| `username` | Identificador do usuário autenticado (chave única / pseudonym padrão). |
| `credentialId` | ID (Base64Url) da credencial FIDO2 utilizada na cerimônia. |
| `authnMethod` | Método de autenticação realizado (registro ou asserção WebAuthn). |
| `userVerified` | Indica (`true`/`false`) se houve verificação local do portador (biometria ou PIN). |

---

## 6. Build e Deploy no PingFederate

### 6.1. Build do Integration Kit

Pré-requisitos: **JDK 17+** e **Apache Maven 3.8+**.

```bash
chmod +x ./scripts/package-kit.sh
./scripts/package-kit.sh
```

### 6.2. Instalação nos Nós do PingFederate

Copie os artefatos gerados em `dist/kit/` para o nó **Admin** e todos os nós **Engine** (mantendo a estrutura de pastas de `<PF_HOME>`):

| Origem (`dist/kit/`) | Destino (`<PF_HOME>`) |
| :--- | :--- |
| `deploy/pingfederate-webauthn-adapter-1.0.0.jar` | `server/default/deploy/` |
| `template/webauthn.authn.template.html` e `template/assets/` | `server/default/conf/template/` |
| `language-packs/webauthn-messages.properties` | `server/default/conf/language-packs/` |

Após copiar os arquivos:
1. Reinicie os nós do PingFederate para carregar o plugin (`PF-INF/idp-authn-adapters`).
2. Acesse **Authentication → Integration → IdP Adapters** (ou `/pf-admin-api/v1/idp/adapters`) e crie uma instância do **`Standalone WebAuthn / FIDO2 IdP Adapter`**.
3. Associe a instância a uma **Authentication Policy** e execute **Replicate Configuration**.

---

## 7. Pontos de Atenção Operacionais

* **Vínculo de `rpId` e `Allowed Origins`:** No padrão WebAuthn/FIDO2, toda Passkey é vinculada criptograficamente ao `rpId`. Caso o domínio ou IP público de acesso ao PingFederate mude, `rpId`, `Allowed Origins`, Ingress e `baseUrl` devem ser atualizados — passkeys registradas no domínio anterior deixarão de funcionar.
* **Ambiente em Cluster:** Nunca utilize `Use In-Memory Credential Store` em ambientes com múltiplos nós Engine, pois o estado em memória é isolado por JVM. Utilize sempre um **LDAP Data Store** compartilhado (ex.: PingDirectory).
