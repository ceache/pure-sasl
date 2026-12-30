# GNU SASL (libgsasl) test server for the pure-sasl integration-test suite.
#
# Runs an Alpine-based daemon backed by libgsasl (and MIT krb5 GSSAPI) on:
#   * TCP port 2443 (clear)
#   * TCP port 2444 (TLS, when server certificates are mounted at /certs)

FROM alpine:3.20

RUN apk add --no-cache libgsasl krb5-libs python3

COPY server.py /usr/local/bin/gsasl-test-server.py
RUN chmod 755 /usr/local/bin/gsasl-test-server.py

EXPOSE 2443 2444

ENTRYPOINT ["python3", "-u", "/usr/local/bin/gsasl-test-server.py"]
