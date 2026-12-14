#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

log() {
  echo "==> $*"
}

err() {
  echo "ERRO: $*" >&2
  exit 1
}

# Carrega variaveis de um arquivo .env apenas se ainda nao estiverem definidas no ambiente.
load_env_file() {
  local env_file="${ENV_FILE:-${PROJECT_ROOT}/.env.deploy}"
  if [[ ! -f "${env_file}" ]]; then
    return 0
  fi

  log "Carregando variaveis nao definidas a partir de ${env_file}..."
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line#"${line%%[![:space:]]*}"}"
    [[ -z "${line}" || "${line}" == \#* ]] && continue
    [[ "${line}" == export\ * ]] && line="${line#export }"

    if [[ "${line}" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      local key="${BASH_REMATCH[1]}"
      local val="${BASH_REMATCH[2]}"
      # Remove aspas externas simples ou duplas, se houver.
      if [[ "${val}" =~ ^\"(.*)\"$ || "${val}" =~ ^\'(.*)\'$ ]]; then
        val="${BASH_REMATCH[1]}"
      fi
      if [[ -z "${!key+x}" ]]; then
        export "${key}=${val}"
      fi
    fi
  done < "${env_file}"
}

run_cmd() {
  if [[ "${DRY_RUN}" == "true" ]]; then
    printf '[DRY-RUN]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

require_var() {
  local var_name="$1"
  if [[ -z "${!var_name:-}" ]]; then
    err "Variavel obrigatoria '${var_name}' nao definida. Consulte DEPLOY.md."
  fi
}

load_env_file

DEPLOY_MODE="${DEPLOY_MODE:-}"
BUILD_BEFORE_DEPLOY="${BUILD_BEFORE_DEPLOY:-false}"
DRY_RUN="${DRY_RUN:-false}"
KIT_DIR="${KIT_DIR:-${PROJECT_ROOT}/dist/kit}"
PF_SERVER_PROFILE="${PF_SERVER_PROFILE:-default}"

DEPLOY_JAR="${DEPLOY_JAR:-true}"
DEPLOY_TEMPLATE="${DEPLOY_TEMPLATE:-true}"
DEPLOY_LANGUAGE_PACK="${DEPLOY_LANGUAGE_PACK:-true}"

JAR_FILE="${KIT_DIR}/deploy/pingfederate-webauthn-adapter-1.0.0.jar"
TEMPLATE_FILE="${KIT_DIR}/template/webauthn.authn.template.html"
CSS_FILE="${KIT_DIR}/template/assets/css/webauthn.css"
JS_FILE="${KIT_DIR}/template/assets/scripts/webauthn.js"
LANG_FILE="${KIT_DIR}/language-packs/webauthn-messages.properties"

require_var "DEPLOY_MODE"

if [[ "${BUILD_BEFORE_DEPLOY}" == "true" ]]; then
  log "Executando build/empacotamento antes do deploy..."
  run_cmd "${SCRIPT_DIR}/package-kit.sh"
fi

if [[ "${DRY_RUN}" != "true" ]]; then
  [[ "${DEPLOY_JAR}" == "true" && ! -f "${JAR_FILE}" ]] && err "JAR nao encontrado: ${JAR_FILE}. Rode ./scripts/package-kit.sh ou defina BUILD_BEFORE_DEPLOY=true."
  [[ "${DEPLOY_TEMPLATE}" == "true" && ! -f "${TEMPLATE_FILE}" ]] && err "Template nao encontrado: ${TEMPLATE_FILE}."
  [[ "${DEPLOY_LANGUAGE_PACK}" == "true" && ! -f "${LANG_FILE}" ]] && err "Language pack nao encontrado: ${LANG_FILE}."
fi

deploy_local() {
  require_var "PF_HOME"

  local base_dir="${PF_HOME%/}/server/${PF_SERVER_PROFILE}"
  local deploy_dir="${base_dir}/deploy"
  local template_dir="${base_dir}/conf/template"
  local lang_dir="${base_dir}/conf/language-packs"

  log "Iniciando deploy local em ${base_dir}..."
  run_cmd mkdir -p "${deploy_dir}" "${template_dir}/assets/css" "${template_dir}/assets/scripts" "${lang_dir}"

  [[ "${DEPLOY_JAR}" == "true" ]] && run_cmd cp -f "${JAR_FILE}" "${deploy_dir}/"
  if [[ "${DEPLOY_TEMPLATE}" == "true" ]]; then
    run_cmd cp -f "${TEMPLATE_FILE}" "${template_dir}/"
    [[ -f "${CSS_FILE}" ]] && run_cmd cp -f "${CSS_FILE}" "${template_dir}/assets/css/"
    [[ -f "${JS_FILE}" ]] && run_cmd cp -f "${JS_FILE}" "${template_dir}/assets/scripts/"
  fi
  [[ "${DEPLOY_LANGUAGE_PACK}" == "true" ]] && run_cmd cp -f "${LANG_FILE}" "${lang_dir}/"

  if [[ -n "${PF_RESTART_CMD:-}" ]]; then
    log "Executando comando de reinicio: ${PF_RESTART_CMD}"
    run_cmd bash -c "${PF_RESTART_CMD}"
  fi
}

deploy_ssh() {
  require_var "PF_HOME"
  require_var "PF_SSH_HOSTS"

  local ssh_port="${PF_SSH_PORT:-22}"
  local base_dir="${PF_HOME%/}/server/${PF_SERVER_PROFILE}"
  local deploy_dir="${base_dir}/deploy"
  local template_dir="${base_dir}/conf/template"
  local lang_dir="${base_dir}/conf/language-packs"

  local -a ssh_opts=(-p "${ssh_port}")
  local -a scp_opts=(-P "${ssh_port}")
  if [[ -n "${PF_SSH_KEY:-}" ]]; then
    ssh_opts+=(-i "${PF_SSH_KEY}")
    scp_opts+=(-i "${PF_SSH_KEY}")
  fi
  if [[ -n "${PF_SSH_OPTS:-}" ]]; then
    # shellcheck disable=SC2206
    local extra_opts=(${PF_SSH_OPTS})
    ssh_opts+=("${extra_opts[@]}")
    scp_opts+=("${extra_opts[@]}")
  fi

  local hosts_normalized="${PF_SSH_HOSTS//,/ }"
  for host in ${hosts_normalized}; do
    local target="${host}"
    if [[ -n "${PF_SSH_USER:-}" && "${host}" != *@* ]]; then
      target="${PF_SSH_USER}@${host}"
    fi

    log "Iniciando deploy via SSH em ${target}:${base_dir}..."
    run_cmd ssh "${ssh_opts[@]}" "${target}" "mkdir -p '${deploy_dir}' '${template_dir}/assets/css' '${template_dir}/assets/scripts' '${lang_dir}'"

    [[ "${DEPLOY_JAR}" == "true" ]] && run_cmd scp "${scp_opts[@]}" "${JAR_FILE}" "${target}:${deploy_dir}/"
    if [[ "${DEPLOY_TEMPLATE}" == "true" ]]; then
      run_cmd scp "${scp_opts[@]}" "${TEMPLATE_FILE}" "${target}:${template_dir}/"
      [[ -f "${CSS_FILE}" ]] && run_cmd scp "${scp_opts[@]}" "${CSS_FILE}" "${target}:${template_dir}/assets/css/"
      [[ -f "${JS_FILE}" ]] && run_cmd scp "${scp_opts[@]}" "${JS_FILE}" "${target}:${template_dir}/assets/scripts/"
    fi
    [[ "${DEPLOY_LANGUAGE_PACK}" == "true" ]] && run_cmd scp "${scp_opts[@]}" "${LANG_FILE}" "${target}:${lang_dir}/"

    if [[ -n "${PF_RESTART_CMD:-}" ]]; then
      log "Executando reinicio remoto em ${target}..."
      run_cmd ssh "${ssh_opts[@]}" "${target}" "${PF_RESTART_CMD}"
    fi
  done
}

deploy_k8s() {
  require_var "PF_K8S_NAMESPACE"

  local pf_home="${PF_HOME:-/opt/out/instance}"
  local base_dir="${pf_home%/}/server/${PF_SERVER_PROFILE}"
  local deploy_dir="${base_dir}/deploy"
  local template_dir="${base_dir}/conf/template"
  local lang_dir="${base_dir}/conf/language-packs"

  local -a kctl=(kubectl)
  if [[ -n "${PF_K8S_CONTEXT:-}" ]]; then
    kctl+=(--context "${PF_K8S_CONTEXT}")
  fi

  local -a cp_container_args=()
  if [[ -n "${PF_K8S_CONTAINER:-}" ]]; then
    cp_container_args+=(-c "${PF_K8S_CONTAINER}")
  fi

  local -a pods=()
  if [[ -n "${PF_K8S_PODS:-}" ]]; then
    local pods_normalized="${PF_K8S_PODS//,/ }"
    read -r -a pods <<< "${pods_normalized}"
  elif [[ -n "${PF_K8S_POD_SELECTOR:-}" ]]; then
    mapfile -t pods < <("${kctl[@]}" get pods -n "${PF_K8S_NAMESPACE}" -l "${PF_K8S_POD_SELECTOR}" -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}')
  else
    err "No modo 'k8s', defina 'PF_K8S_PODS' ou 'PF_K8S_POD_SELECTOR'."
  fi

  if [[ ${#pods[@]} -eq 0 ]]; then
    err "Nenhum pod encontrado no namespace '${PF_K8S_NAMESPACE}'."
  fi

  local -a extra_homes=()
  if [[ -n "${PF_K8S_EXTRA_HOMES:-}" ]]; then
    local extra_normalized="${PF_K8S_EXTRA_HOMES//,/ }"
    read -r -a extra_homes <<< "${extra_normalized}"
  fi

  for pod in "${pods[@]}"; do
    [[ -z "${pod}" ]] && continue
    log "Copiando artefatos para o pod ${PF_K8S_NAMESPACE}/${pod}..."
    [[ "${DEPLOY_JAR}" == "true" ]] && run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${JAR_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${deploy_dir}/pingfederate-webauthn-adapter-1.0.0.jar"
    if [[ "${DEPLOY_TEMPLATE}" == "true" ]]; then
      run_cmd "${kctl[@]}" exec -n "${PF_K8S_NAMESPACE}" "${cp_container_args[@]}" "${pod}" -- mkdir -p "${template_dir}/assets/css" "${template_dir}/assets/scripts"
      run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${TEMPLATE_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${template_dir}/webauthn.authn.template.html"
      [[ -f "${CSS_FILE}" ]] && run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${CSS_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${template_dir}/assets/css/webauthn.css"
      [[ -f "${JS_FILE}" ]] && run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${JS_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${template_dir}/assets/scripts/webauthn.js"
    fi
    [[ "${DEPLOY_LANGUAGE_PACK}" == "true" ]] && run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${LANG_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${lang_dir}/webauthn-messages.properties"

    for extra_home in "${extra_homes[@]}"; do
      [[ -z "${extra_home}" ]] && continue
      local extra_base="${extra_home%/}/server/${PF_SERVER_PROFILE}"
      if [[ "${DRY_RUN}" == "true" ]] || "${kctl[@]}" exec -n "${PF_K8S_NAMESPACE}" "${cp_container_args[@]}" "${pod}" -- test -d "${extra_home%/}" 2>/dev/null; then
        log "Sincronizando artefatos em ${extra_base} no pod ${PF_K8S_NAMESPACE}/${pod}..."
        run_cmd "${kctl[@]}" exec -n "${PF_K8S_NAMESPACE}" "${cp_container_args[@]}" "${pod}" -- mkdir -p "${extra_base}/deploy" "${extra_base}/conf/template/assets/css" "${extra_base}/conf/template/assets/scripts" "${extra_base}/conf/language-packs"
        [[ "${DEPLOY_JAR}" == "true" ]] && run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${JAR_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${extra_base}/deploy/pingfederate-webauthn-adapter-1.0.0.jar"
        if [[ "${DEPLOY_TEMPLATE}" == "true" ]]; then
          run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${TEMPLATE_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${extra_base}/conf/template/webauthn.authn.template.html"
          [[ -f "${CSS_FILE}" ]] && run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${CSS_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${extra_base}/conf/template/assets/css/webauthn.css"
          [[ -f "${JS_FILE}" ]] && run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${JS_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${extra_base}/conf/template/assets/scripts/webauthn.js"
        fi
        [[ "${DEPLOY_LANGUAGE_PACK}" == "true" ]] && run_cmd "${kctl[@]}" cp "${cp_container_args[@]}" "${LANG_FILE}" "${PF_K8S_NAMESPACE}/${pod}:${extra_base}/conf/language-packs/webauthn-messages.properties"
      fi
    done
  done

  if [[ -n "${PF_K8S_RESTART_WORKLOADS:-}" ]]; then
    local workloads_normalized="${PF_K8S_RESTART_WORKLOADS//,/ }"
    for workload in ${workloads_normalized}; do
      log "Reiniciando workload ${workload} em ${PF_K8S_NAMESPACE}..."
      run_cmd "${kctl[@]}" rollout restart -n "${PF_K8S_NAMESPACE}" "${workload}"
    done
  fi
}

case "${DEPLOY_MODE}" in
  local)
    deploy_local
    ;;
  ssh)
    deploy_ssh
    ;;
  k8s)
    deploy_k8s
    ;;
  *)
    err "DEPLOY_MODE invalido: '${DEPLOY_MODE}'. Use 'local', 'ssh' ou 'k8s'."
    ;;
esac

log "Deploy concluido com sucesso (modo=${DEPLOY_MODE})."
