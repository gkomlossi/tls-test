#!/usr/bin/env bash
# Generates:
#   keystore.jks   - private keys (aliases "server" / "client" with serverAuth / clientAuth EKU)
#   trustStore.jks - trusted peer certificates only (used by both client and server)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
KEYSTORE="${PROJECT_DIR}/keystore.jks"
TRUSTSTORE="${PROJECT_DIR}/trustStore.jks"
PASSWORD="${KEYSTORE_PASSWORD:-changeit}"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

echo "Generating certificates in ${WORK_DIR}..."

# Server identity (TLS server authentication)
openssl req -newkey rsa:2048 -nodes \
  -keyout "${WORK_DIR}/server.key" \
  -x509 -days 365 \
  -out "${WORK_DIR}/server.crt" \
  -subj "/CN=localhost/O=TLS Test/C=US" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "keyUsage=digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

# Client identity (TLS client authentication)
openssl req -newkey rsa:2048 -nodes \
  -keyout "${WORK_DIR}/client.key" \
  -x509 -days 365 \
  -out "${WORK_DIR}/client.crt" \
  -subj "/CN=tls-test-client/O=TLS Test/C=US" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "keyUsage=digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=clientAuth"

openssl pkcs12 -export \
  -in "${WORK_DIR}/server.crt" -inkey "${WORK_DIR}/server.key" \
  -out "${WORK_DIR}/server.p12" -name server \
  -passout "pass:${PASSWORD}"

openssl pkcs12 -export \
  -in "${WORK_DIR}/client.crt" -inkey "${WORK_DIR}/client.key" \
  -out "${WORK_DIR}/client.p12" -name client \
  -passout "pass:${PASSWORD}"

rm -f "${KEYSTORE}" "${TRUSTSTORE}"

keytool -importkeystore \
  -srckeystore "${WORK_DIR}/server.p12" -srcstoretype PKCS12 \
  -destkeystore "${KEYSTORE}" -deststoretype JKS \
  -srcstorepass "${PASSWORD}" -deststorepass "${PASSWORD}" \
  -noprompt

keytool -importkeystore \
  -srckeystore "${WORK_DIR}/client.p12" -srcstoretype PKCS12 \
  -destkeystore "${KEYSTORE}" -deststoretype JKS \
  -srcstorepass "${PASSWORD}" -deststorepass "${PASSWORD}" \
  -noprompt

keytool -importcert -alias trust-server \
  -file "${WORK_DIR}/server.crt" \
  -keystore "${TRUSTSTORE}" -storetype JKS \
  -storepass "${PASSWORD}" -noprompt

keytool -importcert -alias trust-client \
  -file "${WORK_DIR}/client.crt" \
  -keystore "${TRUSTSTORE}" -storetype JKS \
  -storepass "${PASSWORD}" -noprompt

echo ""
echo "Keystore (keys):  ${KEYSTORE}"
echo "Trust store:      ${TRUSTSTORE}"
echo "Password:         ${PASSWORD}"
echo ""
echo "Key entries:"
keytool -list -v -keystore "${KEYSTORE}" -storepass "${PASSWORD}" | grep -E '^Alias name:|Extended Key Usage|Subject:'
echo ""
echo "Trust entries:"
keytool -list -v -keystore "${TRUSTSTORE}" -storepass "${PASSWORD}" | grep -E '^Alias name:|Subject:'
