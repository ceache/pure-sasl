# Ephemeral TLS credential generator for the pure-sasl integration-test suite.
#
# Runs as a sidecar (healthcheck: /certs/.ready exists) that writes a
# throwaway PKI into the shared ${PURESASL_TESTING_WORK_DIR}/certs mount:
#
#   certs/
#   ├── cacert.pem                 # CA certificate (world-readable)
#   ├── .ready                     # healthcheck marker
#   ├── server/
#   │   ├── server.key             # server private key
#   │   └── server.pem             # server certificate
#   └── client/
#       ├── client.key             # client private key
#       ├── client.crt             # client certificate (CN=sasluser)
#       ├── client.pem             # client key+cert bundle (PEM)
#       └── cacert.pem             # CA cert for client verification

FROM alpine:3.20

RUN apk add --no-cache openssl

ENV CERTS_DIR=/certs

COPY entrypoint.sh /usr/local/bin/certgen-entrypoint.sh
RUN chmod 755 /usr/local/bin/certgen-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/certgen-entrypoint.sh"]
