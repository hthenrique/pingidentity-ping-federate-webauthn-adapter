#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${PROJECT_ROOT}"

echo "==> [1/3] Compilando e executando testes unitarios com Maven..."
mvn clean package

JAR_NAME="pingfederate-webauthn-adapter-1.0.0.jar"
JAR_PATH="${PROJECT_ROOT}/target/${JAR_NAME}"

if [[ ! -f "${JAR_PATH}" ]]; then
  echo "ERRO: JAR nao encontrado em ${JAR_PATH}" >&2
  exit 1
fi

KIT_DIR="${PROJECT_ROOT}/dist/kit"
ZIP_PATH="${PROJECT_ROOT}/dist/pingfederate-webauthn-integration-kit-1.0.0.zip"

echo "==> [2/3] Montando estrutura de Integration Kit para o PingFederate em ${KIT_DIR}..."
rm -rf "${PROJECT_ROOT}/dist"
mkdir -p "${KIT_DIR}/deploy" "${KIT_DIR}/template/assets/css" "${KIT_DIR}/template/assets/scripts" "${KIT_DIR}/language-packs"

cp "${JAR_PATH}" "${KIT_DIR}/deploy/${JAR_NAME}"
cp "${PROJECT_ROOT}/src/main/resources/template/webauthn.authn.template.html" "${KIT_DIR}/template/"
cp "${PROJECT_ROOT}/src/main/resources/template/assets/css/webauthn.css" "${KIT_DIR}/template/assets/css/"
cp "${PROJECT_ROOT}/src/main/resources/template/assets/scripts/webauthn.js" "${KIT_DIR}/template/assets/scripts/"
cp "${PROJECT_ROOT}/src/main/resources/language-packs/webauthn-messages.properties" "${KIT_DIR}/language-packs/"

echo "==> [3/3] Gerando pacote ZIP (caso zip esteja instalado)..."
if command -v zip >/dev/null 2>&1; then
  (cd "${KIT_DIR}" && zip -qr "${ZIP_PATH}" .)
  echo "Pacote ZIP criado: ${ZIP_PATH}"
fi

echo ""
echo "Integration Kit pronto em: ${KIT_DIR}"
echo "Copie os artefatos para <PF_HOME>/server/default/ (deploy/, conf/template/ e conf/language-packs/) nos nos Admin e Engine do PingFederate."
