# Guia de Deploy Automatizado (`scripts/deploy.sh`)

O script [`scripts/deploy.sh`](./scripts/deploy.sh) realiza o deploy genérico dos artefatos do **PingFederate WebAuthn Adapter** (`.jar`, template `.html` e language pack `.properties`) usando apenas **variáveis de ambiente**. Ele não contém IPs, caminhos ou nomes de cluster fixos, podendo ser executado em qualquer máquina.

---

## 1. Como Configurar as Variáveis

Você pode definir as variáveis de duas formas:

1. **Exportando no shell** (ideal para CI/CD ou execução pontual):
   ```bash
   export DEPLOY_MODE=local
   export PF_HOME=/opt/pingfederate
   ./scripts/deploy.sh
   ```

2. **Usando um arquivo `.env.deploy` na raiz do projeto** (o script carrega automaticamente caso exista, sem sobrescrever variáveis já exportadas no shell):
   ```bash
   cp .env.deploy.example .env.deploy
   # edite .env.deploy com os valores do seu ambiente
   ./scripts/deploy.sh
   ```
   > Para usar outro arquivo de ambiente, defina `ENV_FILE=/caminho/para/meu.env ./scripts/deploy.sh`.

---

## 2. Variáveis Gerais

| Variável | Obrigatória | Padrão | Descrição |
| :--- | :--- | :--- | :--- |
| `DEPLOY_MODE` | **Sim** | — | Modo de deploy: `local`, `ssh` ou `k8s`. |
| `BUILD_BEFORE_DEPLOY` | Não | `false` | Se `true`, executa `./scripts/package-kit.sh` antes de copiar os arquivos. |
| `DRY_RUN` | Não | `false` | Se `true`, apenas imprime os comandos que seriam executados, sem alterar o servidor. |
| `KIT_DIR` | Não | `./dist/kit` | Diretório de origem do kit empacotado. |
| `PF_SERVER_PROFILE` | Não | `default` | Perfil do servidor dentro de `<PF_HOME>/server/<perfil>/`. |
| `DEPLOY_JAR` | Não | `true` | Copia o arquivo `pingfederate-webauthn-adapter-1.0.0.jar` para `deploy/`. |
| `DEPLOY_TEMPLATE` | Não | `true` | Copia o arquivo `webauthn.authn.template.html` para `conf/template/`. |
| `DEPLOY_LANGUAGE_PACK` | Não | `true` | Copia o arquivo `webauthn-messages.properties` para `conf/language-packs/`. |

---

## 3. Variáveis por Modo de Deploy

### Modo `local` (PingFederate na mesma máquina)

| Variável | Obrigatória | Padrão | Descrição |
| :--- | :--- | :--- | :--- |
| `PF_HOME` | **Sim** | — | Caminho de instalação do PingFederate (ex.: `/opt/pingfederate`). |
| `PF_RESTART_CMD` | Não | — | Comando opcional executado após a cópia (ex.: `sudo systemctl restart pingfederate`). |

**Exemplo:**
```bash
DEPLOY_MODE=local \
PF_HOME=/opt/pingfederate \
BUILD_BEFORE_DEPLOY=true \
./scripts/deploy.sh
```

---

### Modo `ssh` (Múltiplos nós Admin / Engine remotos)

Copia os arquivos via `scp` para cada host informado e opcionalmente executa um comando de reinício via `ssh`.

| Variável | Obrigatória | Padrão | Descrição |
| :--- | :--- | :--- | :--- |
| `PF_HOME` | **Sim** | — | Caminho do PingFederate nos servidores remotos (ex.: `/opt/pingfederate`). |
| `PF_SSH_HOSTS` | **Sim** | — | Lista de hosts separados por vírgula ou espaço (ex.: `admin.local,eng1.local`). |
| `PF_SSH_USER` | Não | — | Usuário SSH (omitido se já estiver em `PF_SSH_HOSTS` como `user@host` ou no `~/.ssh/config`). |
| `PF_SSH_PORT` | Não | `22` | Porta SSH. |
| `PF_SSH_KEY` | Não | — | Caminho da chave privada SSH (ex.: `~/.ssh/id_ed25519`). |
| `PF_SSH_OPTS` | Não | — | Opções extras repassadas ao `ssh`/`scp`. |
| `PF_RESTART_CMD` | Não | — | Comando remoto de reinício após a cópia em cada nó. |

**Exemplo:**
```bash
DEPLOY_MODE=ssh \
PF_HOME=/opt/pingfederate \
PF_SSH_USER=pingfed \
PF_SSH_HOSTS="pf-admin.empresa.local,pf-engine-1.empresa.local" \
PF_SSH_KEY=~/.ssh/id_ed25519 \
PF_RESTART_CMD="sudo systemctl restart pingfederate" \
./scripts/deploy.sh
```

---

### Modo `k8s` (Kubernetes / Pods PingFederate)

Copia os arquivos via `kubectl cp` para todos os pods selecionados.

| Variável | Obrigatória | Padrão | Descrição |
| :--- | :--- | :--- | :--- |
| `PF_K8S_NAMESPACE` | **Sim** | — | Namespace onde os pods do PingFederate estão rodando. |
| `PF_K8S_PODS` | Condicional | — | Lista explícita de pods separados por vírgula ou espaço. Obrigatória se `PF_K8S_POD_SELECTOR` não for definida. |
| `PF_K8S_POD_SELECTOR` | Condicional | — | Label selector para descobrir os pods automaticamente (ex.: `app.kubernetes.io/instance=pingfederate`). |
| `PF_HOME` | Não | `/opt/out/instance` | Caminho base do PingFederate dentro do container. |
| `PF_K8S_EXTRA_HOMES` | Não | — | Diretórios extras no container para sincronizar caso existam (ex.: `/opt/in/instance` quando o pod usa *local-profile* montado em `/opt/in` antes do restart). |
| `PF_K8S_CONTEXT` | Não | contexto atual | Contexto do `kubectl` (`--context`). |
| `PF_K8S_CONTAINER` | Não | — | Nome do container dentro do pod (`-c`), caso o pod tenha múltiplos containers. |
| `PF_K8S_RESTART_WORKLOADS` | Não | — | Workloads para reiniciar após a cópia (ex.: `statefulset/pingfederate-admin deployment/pingfederate-engine`). |

**Exemplo:**
```bash
DEPLOY_MODE=k8s \
PF_K8S_NAMESPACE=pingfederate \
PF_K8S_POD_SELECTOR="app.kubernetes.io/instance=pingfederate" \
PF_K8S_RESTART_WORKLOADS="statefulset/pingfederate-admin deployment/pingfederate-engine" \
./scripts/deploy.sh
```

---

## 4. Dicas Úteis

- **Atualizar apenas o template HTML (sem reiniciar o `.jar`):**
  ```bash
  DEPLOY_JAR=false DEPLOY_LANGUAGE_PACK=false DEPLOY_TEMPLATE=true ./scripts/deploy.sh
  ```
- **Simular o deploy antes de executar em outra máquina:**
  ```bash
  DRY_RUN=true ./scripts/deploy.sh
  ```

---

## 5. Exemplo Completo de `.env.deploy`

Abaixo está um exemplo completo de arquivo `.env.deploy` pronto para copiar na raiz do projeto (ajuste apenas o bloco correspondente ao `DEPLOY_MODE` utilizado e remova/comente os demais):

```dotenv
# ==============================================================================
# Configuracao completa de deploy - PingFederate WebAuthn Adapter
# ==============================================================================

# Modo de deploy: local | ssh | k8s
DEPLOY_MODE=k8s

# Opcoes gerais
BUILD_BEFORE_DEPLOY=true
DRY_RUN=false
KIT_DIR=./dist/kit
PF_SERVER_PROFILE=default

# Componentes a enviar
DEPLOY_JAR=true
DEPLOY_TEMPLATE=true
DEPLOY_LANGUAGE_PACK=true

# ------------------------------------------------------------------------------
# Modo k8s (Kubernetes)
# ------------------------------------------------------------------------------
PF_HOME=/opt/out/instance
PF_K8S_EXTRA_HOMES=/opt/in/instance
PF_K8S_CONTEXT=kind-kind
PF_K8S_NAMESPACE=pingidentity
PF_K8S_POD_SELECTOR=app.kubernetes.io/instance=pingfederate
# PF_K8S_PODS=pingfederate-admin-0,pingfederate-engine-0
# PF_K8S_CONTAINER=pingfederate
PF_K8S_RESTART_WORKLOADS="deployment/pingfederate-pingfederate-admin deployment/pingfederate-pingfederate-engine"

# ------------------------------------------------------------------------------
# Modo ssh (VMs / servidores remotos) - use com DEPLOY_MODE=ssh
# ------------------------------------------------------------------------------
# PF_HOME=/opt/pingfederate
# PF_SSH_HOSTS=pf-admin.empresa.local,pf-engine-1.empresa.local
# PF_SSH_USER=pingfed
# PF_SSH_PORT=22
# PF_SSH_KEY=~/.ssh/id_ed25519
# PF_SSH_OPTS="-o StrictHostKeyChecking=accept-new"
# PF_RESTART_CMD="sudo systemctl restart pingfederate"

# ------------------------------------------------------------------------------
# Modo local (mesma maquina) - use com DEPLOY_MODE=local
# ------------------------------------------------------------------------------
# PF_HOME=/opt/pingfederate
# PF_RESTART_CMD="sudo systemctl restart pingfederate"
```

Depois de salvar o `.env.deploy`, execute:

```bash
# 1. Testar sem aplicar alteracoes
DRY_RUN=true ./scripts/deploy.sh

# 2. Executar o deploy real (compilando e enviando tudo)
./scripts/deploy.sh
```
