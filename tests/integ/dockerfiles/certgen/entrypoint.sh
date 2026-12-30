#!/bin/sh
#
# Generate a throwaway CA + server/client TLS credentials into $CERTS_DIR.

set -eu

CERTS_DIR="${CERTS_DIR:-/certs}"
DAYS="${DAYS:-3650}"
SUBJECT_CA="/CN=puresasl-test-ca"
SUBJECT_SERVER="/CN=localhost"
SUBJECT_CLIENT="/CN=sasluser"

mkdir -p "${CERTS_DIR}/server" "${CERTS_DIR}/client"
cd "${CERTS_DIR}"

# ---- Certificate authority ---------------------------------------------
openssl req -x509 -newkey rsa:2048 -days "${DAYS}" -nodes \
    -keyout ca.key -out cacert.pem \
    -subj "${SUBJECT_CA}" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" 2>/dev/null

# ---- Server certificate (signed by the CA) ------------------------------
openssl req -newkey rsa:2048 -days "${DAYS}" -nodes \
    -keyout server/server.key -out server/server.csr \
    -subj "${SUBJECT_SERVER}" 2>/dev/null
openssl x509 -req -in server/server.csr -CA cacert.pem -CAkey ca.key \
    -CAcreateserial -out server/server.pem -days "${DAYS}" \
    -extfile /dev/stdin <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=DNS:gsasl,DNS:localhost,IP:127.0.0.1
EOF

# ---- Client certificate (signed by the CA) ------------------------------
openssl req -newkey rsa:2048 -days "${DAYS}" -nodes \
    -keyout client/client.key -out client/client.csr \
    -subj "${SUBJECT_CLIENT}" 2>/dev/null
openssl x509 -req -in client/client.csr -CA cacert.pem -CAkey ca.key \
    -CAcreateserial -out client/client.crt -days "${DAYS}" \
    -extfile /dev/stdin <<'EOF'
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

{
    cat client/client.key
    cat client/client.crt
} > client/client.pem
cp cacert.pem client/cacert.pem

# ---- Permissions: everything readable by the host test process ----------
chmod 755 "${CERTS_DIR}" "${CERTS_DIR}/server" "${CERTS_DIR}/client"
chmod 644 \
    cacert.pem ca.key \
    server/server.key server/server.pem \
    client/client.key client/client.pem client/client.crt client/cacert.pem

# ---- Healthcheck marker --------------------------------------------------
touch "${CERTS_DIR}/.ready"
chmod 644 "${CERTS_DIR}/.ready"

echo "certgen: wrote TLS credentials to ${CERTS_DIR}"
ls -l "${CERTS_DIR}" "${CERTS_DIR}/server" "${CERTS_DIR}/client"

while :; do
    sleep 3600
done
