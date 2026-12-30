# Test Kerberos KDC for the pure-sasl integration-test suite.
#
# An Alpine-based KDC (krb5kdc) that provisions a throwaway realm on every
# fresh start:
#   * writes /kdc-data/krb5.conf (KRB5_CONFIG)
#   * initializes the principal database (kdb5_util create -s)
#   * creates the SPNs in $SPNS and exports keytabs into /kdc-data/keytabs
#   * runs krb5kdc in the foreground

FROM alpine:3.20

RUN apk add --no-cache krb5 krb5-server tini

COPY --chown=daemon:daemon root/ /

RUN chmod 755 /entrypoint.sh

VOLUME /kdc-data
ENV SPNS="sasluser gsasl/gsasl"
ENV REALM="EXAMPLE.ORG"
ENV KDC_PORT=1088
ENV KDC_SERVICE="kdc"
EXPOSE 1088

ENTRYPOINT ["/sbin/tini", "--", "/entrypoint.sh"]
