# Tutorial Completo: Custom WebAuthn / FIDO2 Adapter no PingFederate (100% Standalone)

Este guia documenta de ponta a ponta:
1. **Como o adapter funciona por dentro** (fluxo criptográfico FIDO2, proteção de estado no servidor e persistência no PingDirectory).
2. **Onde colocar cada arquivo dentro do PingFederate** (caminhos exatos em VM/Bare-metal, containers Docker/Kubernetes e Git Server Profile).
3. **Como configurar passo a passo no PingFederate** (pela Console Web tela a tela e via Admin REST API), tanto como **2º Fator (MFA)** quanto **100% Passwordless**.

---

## Parte 1: Como o Adapter Funciona por Dentro

O PingFederate puro não traz um servidor WebAuthn/FIDO2 local embutido (os kits comerciais da Ping delegam essa etapa para serviços externos como PingID, PingOne MFA ou PingAM/Ping AIC). Este adapter resolve isso executando toda a cerimônia FIDO2 **100% dentro da JVM do próprio PingFederate**.

### 1.1. Visão da Arquitetura

```text
Navegador do Usuário (HTTPS)
   │
   │  1. Inicia fluxo de autenticação (OAuth2 / OIDC / SAML)
   ▼
PingFederate Engine (https://<PF_ENGINE_HOST>)
   │  ├─ Executa o plugin: WebAuthnIdpAdapter (IdpAuthenticationAdapterV2)
   │  ├─ Gera desafio criptográfico CSPRNG + Token CSRF + CSP Nonce
   │  ├─ Salva o desafio na sessão transacional do cluster (TransactionalStateSupport)
   │  └─ Renderiza o template Velocity: webauthn.authn.template.html
   ▼
Navegador + Autenticador FIDO2 (YubiKey / Touch ID / Windows Hello / Dispositivo Móvel)
   │  ├─ Registro (1º acesso): navigator.credentials.create({ publicKey })
   │  └─ Login (próximos):     navigator.credentials.get({ publicKey })
   │  └─ Envia POST assinado de volta para o resumePath do PingFederate
   ▼
WebAuthnCeremonyService (Yubico java-webauthn-server)
   │  ├─ Valida Token CSRF em tempo constante
   │  ├─ Verifica Origin HTTPS, Relying Party ID (rpId), Challenge e chave COSE
   │  └─ Valida e incrementa o signatureCount (proteção contra autenticadores clonados)
   ▼
LdapWebAuthnCredentialStore (UnboundID LDAP SDK + DataSourceAccessor)
   │  └─ Lê/grava a chave pública direto no perfil do usuário no PingDirectory (LDAP)
   ▼
PingFederate Engine
   └─ Retorna AUTHN_STATUS.SUCCESS -> Preenche Policy Contract -> Emite Token JWT/SAML
```

### 1.2. Papel de Cada Componente do Projeto

| Arquivo / Pacote | Responsabilidade |
| :--- | :--- |
| `src/main/resources/PF-INF/idp-authn-adapters` | Descritor lido pelo PingFederate durante o boot para registrar automaticamente a classe `WebAuthnIdpAdapter`. |
| `adapter/WebAuthnIdpAdapter.java` | Implementa `IdpAuthenticationAdapterV2`: define os campos de configuração da Console Admin, coordena as requisições HTTP (`GET` inicial e `POST` de retorno), gerencia o estado no `TransactionalStateSupport` e entrega os atributos do contrato (`username`, `credentialId`, `authnMethod`, `userVerified`). |
| `service/WebAuthnCeremonyService.java` | Encapsula a biblioteca oficial `com.yubico:webauthn-server-core`, validando curvas criptográficas, formato CBOR/COSE, `rpId`, `origin` e contadores de assinatura. |
| `store/LdapWebAuthnCredentialStore.java` | Reutiliza o **LDAP Data Store** já configurado no PingFederate (`DataSourceAccessor`) e sua cadeia de certificados confiáveis (`TrustedCAAccessor`) para consultar e gravar credenciais no **PingDirectory** usando filtros parametrizados (imunes a *LDAP Injection*). |
| `store/InMemoryWebAuthnCredentialStore.java` | Armazenamento em memória opcional (habilitável por checkbox na Console) para testes rápidos de homologação em nó único sem dependência de LDAP. |
| `template/webauthn.authn.template.html` | Página HTML/Velocity servida pelo `pingfederate-engine` que invoca a API nativa WebAuthn do navegador sob cabeçalhos `Content-Security-Policy` com `nonce`. |

### 1.3. Como a Chave Pública Fica Salva no PingDirectory (Sem Alterar Schema!)

Nenhuma chave privada jamais sai do dispositivo do usuário — o servidor armazena apenas a **chave pública COSE** e metadados públicos da credencial.

Para funcionar **imediatamente em qualquer instalação padrão do PingDirectory (ou OpenLDAP/AD)** sem exigir extensão de schema LDAP, o adapter utiliza por padrão o atributo multivalorado `carLicense` da classe padrão `inetOrgPerson` (podendo ser alterado na Console para `labeledURI` ou para um atributo customizado como `webauthnDeviceProfiles`).

Cada credencial registrada adiciona um valor estruturado e indexável por prefixo:

```text
pf-webauthn:v1:<userHandleBase64Url>:<credentialIdBase64Url>:{"credentialIdBase64Url":"...","publicKeyCoseBase64Url":"...","signatureCount":1,...}
```

- **Fluxo MFA (usuário já identificado):** busca a entrada do usuário via filtro parametrizado `(uid=<usuario>)` e carrega suas chaves públicas.
- **Fluxo 100% Passwordless (sem digitar usuário):** o navegador apresenta o `userHandle` da Passkey residente e o adapter localiza o dono diretamente via filtro de prefixo `(carLicense=pf-webauthn:v1:<userHandle>:*)`.

---

## Parte 2: Build e Onde Colocar os Arquivos no PingFederate

### 2.1. Compilar e Gerar o Integration Kit

Na raiz do projeto `pingfederate-webauthn-adapter`, execute:

```bash
./scripts/package-kit.sh
```

O script executa os testes automatizados, empacota o `.jar` sombreado (*shaded JAR* com dependências isoladas para evitar conflitos de *classpath*) e monta o diretório `./dist/kit/` (além do arquivo `./dist/pingfederate-webauthn-integration-kit-1.0.0.zip`) contendo **3 artefatos**:

1. `dist/kit/deploy/pingfederate-webauthn-adapter-1.0.0.jar`
2. `dist/kit/template/webauthn.authn.template.html`
3. `dist/kit/language-packs/webauthn-messages.properties`

---

### 2.2. Destino Exato de Cada Arquivo no PingFederate

Dentro da estrutura padrão `<PF_HOME>/server/default/` do PingFederate, cada arquivo deve ser posicionado no respectivo diretório:

| Arquivo do Kit | Instalação Tradicional (VM / Bare-metal) | Container Oficial (`pingidentity/pingfederate`) |
| :--- | :--- | :--- |
| `pingfederate-webauthn-adapter-1.0.0.jar` | `<PF_HOME>/server/default/deploy/` | `/opt/out/instance/server/default/deploy/` |
| `webauthn.authn.template.html` | `<PF_HOME>/server/default/conf/template/` | `/opt/out/instance/server/default/conf/template/` |
| `webauthn-messages.properties` | `<PF_HOME>/server/default/conf/language-packs/` | `/opt/out/instance/server/default/conf/language-packs/` |

> **⚠️ Regras Importantes para Ambientes em Cluster (`Admin` + `Engines`):**
> 1. **A Replicação de Configuração não transfere binários `.jar` nem templates `.html`:** os 3 arquivos devem estar presentes tanto no nó **Admin** (para exibição e configuração na Console) quanto em **todos os nós Engine** (que processam o tráfego de autenticação).
> 2. **Reinicialização ao adicionar um novo `.jar`:** o PingFederate descobre novos plugins em `server/default/deploy/` durante a inicialização. Após copiar o `.jar` pela primeira vez, reinicie o Admin e os Engines.

---

### 2.3. Formas de Instalação por Tipo de Ambiente

#### Opção A — Instalação em Servidor Tradicional / VM

```bash
PF_HOME="/opt/pingfederate"

cp ./dist/kit/deploy/pingfederate-webauthn-adapter-1.0.0.jar "${PF_HOME}/server/default/deploy/"
cp ./dist/kit/template/webauthn.authn.template.html "${PF_HOME}/server/default/conf/template/"
cp ./dist/kit/language-packs/webauthn-messages.properties "${PF_HOME}/server/default/conf/language-packs/"

# Reinicie o servico do PingFederate em todos os nos (Admin e Engines)
systemctl restart pingfederate
```

#### Opção B — Instalação Direta em Kubernetes via `kubectl cp`

```bash
NAMESPACE="<SEU_NAMESPACE>"
KIT_DIR="./dist/kit"

# 1. Copiar artefatos para o pod Admin e todos os pods Engine
for POD in $(kubectl get pods -n "${NAMESPACE}" -o name | grep pingfederate | cut -d/ -f2); do
  echo "Instalando kit no pod ${POD}..."
  kubectl cp "${KIT_DIR}/deploy/pingfederate-webauthn-adapter-1.0.0.jar" \
    "${NAMESPACE}/${POD}:/opt/out/instance/server/default/deploy/pingfederate-webauthn-adapter-1.0.0.jar"
  kubectl cp "${KIT_DIR}/template/webauthn.authn.template.html" \
    "${NAMESPACE}/${POD}:/opt/out/instance/server/default/conf/template/webauthn.authn.template.html"
  kubectl cp "${KIT_DIR}/language-packs/webauthn-messages.properties" \
    "${NAMESPACE}/${POD}:/opt/out/instance/server/default/conf/language-packs/webauthn-messages.properties"
done

# 2. Reiniciar Admin e Engines para registrar o descritor do plugin
kubectl rollout restart statefulset -n "${NAMESPACE}" -l app.kubernetes.io/name=pingfederate-admin
kubectl rollout restart deployment -n "${NAMESPACE}" -l app.kubernetes.io/name=pingfederate-engine
```

*(Ajuste os nomes dos recursos no `rollout restart` conforme os labels/nomes do seu Helm release).*

#### Opção C — Instalação Imutável via Git Server Profile (Recomendado para Produção / Kubernetes)

Em implantações baseadas nas imagens `ping-devops`, adicione os 3 arquivos diretamente ao seu repositório de **Server Profile** para que qualquer novo pod `engine` criado por *autoscaling* já suba com o plugin instalado:

```text
server-profiles/
└── pingfederate/
    └── instance/
        └── server/
            └── default/
                ├── deploy/
                │   └── pingfederate-webauthn-adapter-1.0.0.jar
                └── conf/
                    ├── template/
                    │   └── webauthn.authn.template.html
                    └── language-packs/
                        └── webauthn-messages.properties
```

---

## Parte 3: Como Configurar no PingFederate (Console Web Passo a Passo)

Acesse a Console Administrativa do PingFederate (`https://<PF_ADMIN_HOST>/pingfederate/app`).

> **Boas práticas na Console do PingFederate:** ao concluir um assistente clicando em **`Done`**, lembre-se sempre de clicar no botão **`Save`** na tela seguinte; e, ao finalizar todas as alterações, execute **`Replicate Configuration`**.

---

### Passo 1: Validar ou Cadastrar o Data Store LDAP (PingDirectory)

Caso o seu diretório LDAP já esteja cadastrado em **`System` $\rightarrow$ `Data & Credential Stores` $\rightarrow$ `Data Stores`**, avance para o **Passo 2**. Caso contrário:

1. Navegue até **`System` $\rightarrow$ `Data & Credential Stores` $\rightarrow$ `Data Stores`** e clique em **`Add New Data Store`**.
2. **Name:** `PingDirectory` | **Type:** `LDAP` $\rightarrow$ **`Next`**.
3. **Hostname(s):** informe o host e porta do diretório (ex.: `pingdirectory:1636` com `Use LDAPS` habilitado e CA importada em *Trusted CAs*, ou `pingdirectory:1389` em rede interna isolada).
4. **LDAP Type:** `PingDirectory`.
5. **User DN** e **Password:** informe a conta de serviço com permissão de leitura e escrita no atributo de credenciais dos usuários.
6. Clique em **`Test Connection`**, avance até **`Done`** e clique em **`Save`**.

---

### Passo 2: Criar a Instância do `Standalone WebAuthn / FIDO2 IdP Adapter`

1. No menu superior, selecione **`Authentication`**.
2. No menu lateral esquerdo, acesse **`Integration` $\rightarrow$ `IdP Adapters`**.
3. Clique em **`Create New Instance`**.
4. Aba **Type**:
   - **Instance Name:** `Standalone WebAuthn FIDO2`
   - **Instance ID:** `StandaloneWebAuthnAdapter`
   - **Type:** selecione **`Standalone WebAuthn / FIDO2 IdP Adapter`**
   - Clique em **`Next`**.
5. Aba **IdP Adapter** — preencha os parâmetros conforme o ambiente:

   | Campo | Exemplo de Valor | Descrição |
   | :--- | :--- | :--- |
   | **Relying Party ID (rpId)** | `sso.empresa.com` | **Obrigatório.** Domínio efetivo (sem `https://` e sem porta) acessado pelo navegador do usuário no PingFederate Engine. |
   | **Relying Party Name** | `Portal Corporativo SSO` | Nome amigável exibido pelo navegador/sistema operacional durante o prompt de biometria ou chave. |
   | **Allowed Origins** | `https://sso.empresa.com` | Origem HTTPS exata (incluindo `:porta` apenas se não usar a porta padrão `443`). Aceita múltiplas origens separadas por vírgula. |
   | **LDAP Data Store** | `PingDirectory` | Data Store LDAP previamente cadastrado no PingFederate. |
   | **Base DN** | `ou=people,dc=example,dc=com` | Base DN onde residem os objetos de usuário. |
   | **Username Attribute** | `uid` | Atributo identificador de login do usuário (ex.: `uid`, `mail`, `sAMAccountName`). |
   | **WebAuthn Credential Attribute** | `carLicense` | Atributo multivalorado LDAP onde os registros públicos FIDO2 serão persistidos (`carLicense`, `labeledURI` ou atributo dedicado). |
   | **User Verification Requirement** | `Preferred (Recomendado)` | Solicita biometria/PIN local quando suportado pelo dispositivo (`Required` exige sempre). |
   | **Passkey / Resident Key Requirement** | `Preferred (Passkey quando suportado)` | Solicita criação de Passkey residente quando suportado (`Required` força credencial *discoverable*). |
   | **Allow Self-Registration on First Login** | ✅ Marcado | Permite que usuários sem chave cadastrada registrem sua primeira Passkey durante o fluxo de login. |
   | **Allow Passwordless Passkey Login** | ✅ Marcado | Habilita o botão *"Entrar direto com Passkey"* quando nenhum usuário vier encadeado de um adapter anterior. |
   | **Use In-Memory Credential Store** | ⬜ Desmarcado | Mantenha **desmarcado** em ambientes reais/clusters para persistir no LDAP. Marque apenas em testes isolados de nó único sem LDAP. |
   | **HTML Template Name** | `webauthn.authn.template.html` | Nome do template Velocity instalado em `server/default/conf/template/`. |

   - Clique em **`Next`**.
6. Aba **Extended Contract**: clique em **`Next`**.
7. Aba **Adapter Attributes**:
   - Marque a opção **`Pseudonym`** na linha do atributo **`username`**.
   - Clique em **`Next`**.
8. Aba **Configure Adapter Contract**: clique em **`Next`**.
9. Aba **Summary**: clique em **`Done`** e depois em **`Save`** na listagem de adapters.

---

### Passo 3: Configurar a Política de Autenticação (`Authentication Policies`)

Acesse **`Authentication` $\rightarrow$ `Policies` $\rightarrow$ `Policies`** (com **`IdP Authentication Policies`** habilitado) e escolha a topologia desejada:

---

#### Topologia A: WebAuthn como 2º Fator — MFA (Senha + Passkey / Chave de Segurança)

O usuário autentica primeiro com usuário e senha (`HTML Form Adapter`) e em seguida valida (ou registra no 1º acesso) sua Passkey/YubiKey:

```text
Policy: MFA WebAuthn Policy
 └─ IdP Adapter: HTML Form Adapter
     ├─ Fail    ──► Done
     └─ Success ──► IdP Adapter: Standalone WebAuthn FIDO2   [Configurar Options -> Incoming User ID]
                     ├─ Fail    ──► Done
                     └─ Success ──► Policy Contract: Default Auth Policy Contract
```

1. No nó inicial da política, selecione **`IdP Adapters` $\rightarrow$ `HTML Form Adapter`**.
2. No ramo **`Success`**, selecione **`IdP Adapters` $\rightarrow$ `Standalone WebAuthn FIDO2`**.
3. **Configuração Obrigatória de Encadeamento:** clique em **`Options`** logo abaixo de `Standalone WebAuthn FIDO2`:
   - **Incoming User ID — Source:** `Adapter (HTMLFormAdapter)`
   - **Attribute:** `username`
   - Marque **`User ID Authenticated`** e clique em **`Done`**.
4. No ramo **`Success`** de `Standalone WebAuthn FIDO2`, selecione o **`Policy Contract`** desejado e, em **`Contract Mapping`**, preencha `subject` a partir de `Adapter (StandaloneWebAuthnAdapter) -> username`.
5. Clique em **`Done`** e depois em **`Save`**.

---

#### Topologia B: 100% Passwordless (Sem Senha)

O usuário entra diretamente pelo adapter WebAuthn (informando apenas o identificador de usuário ou clicando em *"Entrar direto com Passkey"*):

```text
Policy: Passwordless WebAuthn Policy
 └─ IdP Adapter: Standalone WebAuthn FIDO2
     ├─ Fail    ──► Done
     └─ Success ──► Policy Contract: Default Auth Policy Contract
```

1. No nó raiz da política, selecione diretamente **`IdP Adapters` $\rightarrow$ `Standalone WebAuthn FIDO2`**.
2. Em **`Success`**, selecione o **`Policy Contract`** e mapeie `subject` $\leftarrow$ `Adapter (StandaloneWebAuthnAdapter) -> username`.
3. Clique em **`Done`** e **`Save`**.

---

### Passo 4: Replicar a Configuração no Cluster

1. Acesse **`System` $\rightarrow$ `Server` $\rightarrow$ `Cluster Management`**.
2. Clique em **`Replicate Configuration`** para publicar o novo adapter e a política em todos os nós Engine.

---

## Parte 4: Automação via Admin REST API

Para provisionar a instância do adapter via automação/CI-CD em vez da Console Web, edite os placeholders em `./examples/webauthn-idp-adapter.local.json` (ou substitua com `envsubst`) e envie para a Admin API do PingFederate:

```bash
export PF_ADMIN_HOST="<PF_ADMIN_HOST>"
export PF_ADMIN_USER="administrator"
export PF_ADMIN_PASS="<SENHA_ADMIN>"

export PF_RP_ID="<PF_ENGINE_HOST>"
export LDAP_DATASTORE_ID="<ID_DO_LDAP_DATASTORE>"
export USE_IN_MEMORY_STORE="false"

# 1. Renderizar payload e criar a instancia do Adapter
envsubst < ./examples/webauthn-idp-adapter.local.json > /tmp/webauthn-adapter-payload.json

curl -k -sS -X POST \
  -u "${PF_ADMIN_USER}:${PF_ADMIN_PASS}" \
  -H "X-XSRF-Header: PingFederate" \
  -H "Content-Type: application/json" \
  -d @/tmp/webauthn-adapter-payload.json \
  "https://${PF_ADMIN_HOST}/pf-admin-api/v1/idp/adapters"

# 2. Replicar configuracao para os nos Engine
curl -k -sS -X POST \
  -u "${PF_ADMIN_USER}:${PF_ADMIN_PASS}" \
  -H "X-XSRF-Header: PingFederate" \
  "https://${PF_ADMIN_HOST}/pf-admin-api/v1/cluster/replicate"
```

---

## Parte 5: Validação no Navegador e Troubleshooting

### Executando um Teste OAuth2 / OIDC
Inicie um fluxo de autorização acessando o PingFederate Engine via **HTTPS** exatamente pelo domínio configurado no `rpId`:

```text
https://<PF_ENGINE_HOST>/as/authorization.oauth2?client_id=<CLIENT_ID>&response_type=code&scope=openid%20profile%20email&redirect_uri=<REDIRECT_URI>
```

1. **Primeiro acesso do usuário:** o adapter identifica a ausência de chaves registradas para a conta e apresenta a tela **"Registrar Passkey / Chave FIDO2"**. Após tocar a chave de segurança ou confirmar a biometria do dispositivo, a chave pública é gravada no LDAP e a sessão é autenticada.
2. **Acessos subsequentes:** o adapter carrega os descritores do LDAP e aciona imediatamente o desafio criptográfico de verificação no navegador.

---

### Troubleshooting de Problemas Comuns

| Sintoma | Causa Provável | Solução |
| :--- | :--- | :--- |
| Navegador exibe erro de suporte WebAuthn ou `NotAllowedError` / `SecurityError` imediato | O padrão W3C WebAuthn exige contexto HTTPS confiável (certificados autoassinados não confiáveis pelo SO/navegador ou acesso por endereço IP bloqueiam a API `navigator.credentials`). | 1) Acesse sempre via FQDN (`https://<PF_ENGINE_HOST>`).<br>2) Garanta que a cadeia CA do certificado TLS seja confiável na estação cliente. |
| Falha ao finalizar registro com mensagem *"Verifique o domínio HTTPS (rpId)"* | Divergência entre a URL acessada no navegador e os campos `Relying Party ID (rpId)` ou `Allowed Origins`. | Confira se `rpId` contém apenas o hostname (sem protocolo/porta) e se `Allowed Origins` contém o esquema `https://` completo (com `:porta` caso não utilize `443`). |
| O tipo `Standalone WebAuthn / FIDO2 IdP Adapter` não aparece na Console | O arquivo `.jar` não foi copiado para `server/default/deploy/` no nó Admin ou o processo ainda não foi reiniciado. | Verifique a presença do `.jar` no nó Admin e reinicie o serviço/pod. |
| Erro `TemplateRendererUtilException: webauthn.authn.template.html` durante o login | O arquivo `.html` foi copiado apenas para o nó Admin, estando ausente em um ou mais nós Engine. | Copie `webauthn.authn.template.html` para `server/default/conf/template/` em todos os nós Engine. |
