#!/bin/sh
#
# Test Kerberos KDC bootstrap + foreground krb5kdc.

set -e

KDC_SERVICE="${KDC_SERVICE:-kdc}"

WRK_DIR="/kdc-data"
KDC_DIR="${WRK_DIR}/krb5kdc"
LOG_DIR="${WRK_DIR}/logs"
KTB_DIR="${WRK_DIR}/keytabs"

mkdir -p "${KDC_DIR}" "${LOG_DIR}" "${KTB_DIR}"

export KRB5_CONFIG="${WRK_DIR}/krb5.conf"

KDC_PORT="${KDC_PORT:-1088}"
SPNS="${SPNS:-sasluser gsasl/gsasl}"
REALM="${REALM:-EXAMPLE.ORG}"
DOMAIN="${DOMAIN:-$(printf '%s' "${REALM}" | tr '[:upper:]' '[:lower:]')}"

cat <<EOF >"${KRB5_CONFIG}"
[logging]
 default = FILE:${LOG_DIR}/krb5libs.log
 kdc = FILE:${LOG_DIR}/krb5kdc.log
 admin_server = FILE:${LOG_DIR}/kadmind.log

[libdefaults]
 dns_lookup_realm = false
 ticket_lifetime = 24h
 renew_lifetime = 7d
 forwardable = true
 rdns = false
 default_realm = ${REALM}

[realms]
 ${REALM} = {
  database_name = ${KDC_DIR}/principal
  admin_keytab = FILE:${KDC_DIR}/kadm5.keytab
  key_stash_file = ${KDC_DIR}/stash
  kdc_listen = 0.0.0.0:${KDC_PORT}
  kdc_tcp_listen = 0.0.0.0:${KDC_PORT}
  kdc = ${KDC_SERVICE}:${KDC_PORT}
  default_domain = ${DOMAIN}
 }

[domain_realm]
 .${DOMAIN} = ${REALM}
 ${DOMAIN} = ${REALM}
EOF

if [ ! -f "${KDC_DIR}/principal" ]; then
    printf 'passwd123\npasswd123\n' | kdb5_util create -s
fi

for SPN in ${SPNS}; do
    KTFILE="${KTB_DIR}/$(printf '%s' "${SPN}" | tr '/' '#').keytab"
    kadmin.local -q "add_principal -randkey ${SPN}@${REALM}" >/dev/null 2>&1 || true
    kadmin.local -q "ktadd -k ${KTFILE} -norandkey ${SPN}@${REALM}"
done

# Client keytab for sasluser@EXAMPLE.ORG
cp -f "${KTB_DIR}/sasluser.keytab" "${KTB_DIR}/client.keytab"

# Service principals for gsasl/<host> (127.0.0.1, localhost; gsasl/gsasl is in SPNS)
for CLIENT_HOST in 127.0.0.1 localhost; do
    kadmin.local -q "add_principal -randkey gsasl/${CLIENT_HOST}@${REALM}" >/dev/null 2>&1 || true
    kadmin.local -q "ktadd -k ${KTB_DIR}/gsasl#${CLIENT_HOST}.keytab -norandkey gsasl/${CLIENT_HOST}@${REALM}"
done

kadmin.local -q "ktadd -k ${KTB_DIR}/server.keytab -norandkey \
gsasl/127.0.0.1@${REALM} gsasl/localhost@${REALM} gsasl/gsasl@${REALM}"

chmod 755 "${WRK_DIR}" "${KDC_DIR}" "${LOG_DIR}" "${KTB_DIR}"
chmod 644 "${KRB5_CONFIG}"
chmod 644 "${KTB_DIR}"/*.keytab

echo "Starting KDC for ${REALM} on port ${KDC_PORT}..."
exec krb5kdc \
    -P "${KDC_DIR}/kdc.pid" \
    -p "${KDC_PORT}" \
    -r "${REALM}" \
    -n
