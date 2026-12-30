"""End-to-end SASL mechanism integration tests against containerized libgsasl."""

from __future__ import annotations

import pytest

from puresasl import QOP, SASLError, SASLProtocolException


class TestMechlistAndSelection:
    """Server mechanism advertisement and SASLClient.choose_mechanism()."""

    def test_server_advertises_core_mechanisms(self, gsasl_server):
        with gsasl_server.connect() as session:
            mechs = session.mechlist()
        for expected in (
            "ANONYMOUS",
            "PLAIN",
            "EXTERNAL",
            "CRAM-MD5",
            "DIGEST-MD5",
        ):
            assert expected in mechs

    def test_choose_mechanism_from_server_list(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism=None,
            username="sasluser",
            password="saslpass",
        )
        with gsasl_server.connect() as session:
            mechs = [m for m in session.mechlist() if m != "GSSAPI"]
            client.choose_mechanism(mechs)
            assert client.mechanism == "DIGEST-MD5"
            session.authenticate(client)
            assert client.complete is True


class TestAnonymousMechanism:
    """ANONYMOUS mechanism tests."""

    def test_anonymous_success(self, gsasl_server):
        client = gsasl_server.get_client(mechanism="ANONYMOUS")
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True

    def test_anonymous_chosen_when_allowed(self, gsasl_server):
        client = gsasl_server.get_client(mechanism=None)
        client.choose_mechanism(["ANONYMOUS"], allow_anonymous=True)
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True


class TestPlainMechanism:
    """PLAIN mechanism tests."""

    def test_plain_valid_credentials(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="PLAIN",
            username="sasluser",
            password="saslpass",
        )
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True
            assert client.wrap(b"hello") == b"hello"
            assert client.unwrap(b"world") == b"world"

    def test_plain_unicode_credentials(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="PLAIN",
            username="user\u00e4",
            password="pass\u00e4",
        )
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True

    def test_plain_with_authorization_id(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="PLAIN",
            username="sasluser",
            password="saslpass",
            authorization_id="authorized_user",
        )
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True

    def test_plain_with_identity_kwarg(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="PLAIN",
            username="sasluser",
            password="saslpass",
            identity="authorized_user",
        )
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True

    def test_plain_invalid_password_rejected(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="PLAIN",
            username="sasluser",
            password="wrong_password",
        )
        with gsasl_server.connect() as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)

    def test_plain_invalid_username_rejected(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="PLAIN",
            username="unknown_user",
            password="saslpass",
        )
        with gsasl_server.connect() as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)

    def test_plain_unauthorized_authzid_rejected(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="PLAIN",
            username="sasluser",
            password="saslpass",
            authorization_id="forbidden_authzid",
        )
        with gsasl_server.connect() as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)

    def test_plain_missing_credentials_raises_sasl_error(self, gsasl_server):
        client = gsasl_server.get_client(mechanism="PLAIN")
        with gsasl_server.connect() as session:
            with pytest.raises(SASLError):
                session.authenticate(client)


class TestCramMD5Mechanism:
    """CRAM-MD5 mechanism tests."""

    def test_cram_md5_valid_credentials(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="CRAM-MD5",
            username="sasluser",
            password="saslpass",
        )
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True

    def test_cram_md5_unicode_credentials(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="CRAM-MD5",
            username="user\u00e4",
            password="pass\u00e4",
        )
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True

    def test_cram_md5_invalid_password_rejected(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="CRAM-MD5",
            username="sasluser",
            password="wrong_password",
        )
        with gsasl_server.connect() as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)

    def test_cram_md5_invalid_username_rejected(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="CRAM-MD5",
            username="no_such_user",
            password="saslpass",
        )
        with gsasl_server.connect() as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)


class TestDigestMD5Mechanism:
    """DIGEST-MD5 mechanism tests."""

    def test_digest_md5_valid_credentials(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="DIGEST-MD5",
            username="sasluser",
            password="saslpass",
        )
        with gsasl_server.connect() as session:
            final = session.authenticate(client)
            assert final.startswith(b"rspauth=")
            assert client.complete is True
            assert client.wrap(b"digest-payload") == b"digest-payload"
            assert client.unwrap(b"digest-payload") == b"digest-payload"

    def test_digest_md5_custom_qops_auth(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="DIGEST-MD5",
            username="sasluser",
            password="saslpass",
            qops=[QOP.AUTH],
        )
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True

    def test_digest_md5_incompatible_qop_raises(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="DIGEST-MD5",
            username="sasluser",
            password="saslpass",
            qops=[QOP.AUTH_CONF],
        )
        with gsasl_server.connect() as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)

    def test_digest_md5_invalid_password_rejected(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="DIGEST-MD5",
            username="sasluser",
            password="wrong_password",
        )
        with gsasl_server.connect() as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)

    def test_digest_md5_invalid_username_rejected(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="DIGEST-MD5",
            username="unknown_user",
            password="saslpass",
        )
        with gsasl_server.connect() as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)


@pytest.mark.sasl_auth("tls", "gssapi")
class TestTLSAndExternalMechanism:
    """TLS transport and EXTERNAL mechanism tests."""

    def test_external_with_client_cert_succeeds(self, gsasl_server):
        client = gsasl_server.get_client(mechanism="EXTERNAL")
        with gsasl_server.connect(use_tls=True, with_client_cert=True) as session:
            session.authenticate(client)
            assert client.wrap(b"tls-data") == b"tls-data"
            assert client.unwrap(b"tls-data") == b"tls-data"

    def test_external_without_client_cert_rejected(self, gsasl_server):
        client = gsasl_server.get_client(mechanism="EXTERNAL")
        with gsasl_server.connect(use_tls=True, with_client_cert=False) as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)

    def test_external_over_plain_tcp_rejected(self, gsasl_server):
        client = gsasl_server.get_client(mechanism="EXTERNAL")
        with gsasl_server.connect(use_tls=False) as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client)


@pytest.mark.sasl_auth("gssapi")
class TestGSSAPIMechanism:
    """GSSAPI (Kerberos) mechanism tests against the containerized MIT KDC."""

    def test_gssapi_default_auth(self, gsasl_server):
        client = gsasl_server.get_client(mechanism="GSSAPI")
        with gsasl_server.connect() as session:
            session.authenticate(client, host=gsasl_server.host)
            assert client.complete is True
            assert client.qop == QOP.AUTH
            assert client.wrap(b"cleartext") == b"cleartext"
            assert client.unwrap(b"cleartext") == b"cleartext"

    def test_gssapi_with_authorization_id(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="GSSAPI",
            authorization_id="authorized_user",
        )
        with gsasl_server.connect() as session:
            session.authenticate(client, host=gsasl_server.host)
            assert client.complete is True

    def test_gssapi_unauthorized_authzid_rejected(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="GSSAPI",
            authorization_id="forbidden_user",
        )
        with gsasl_server.connect() as session:
            with pytest.raises(SASLProtocolException):
                session.authenticate(client, host=gsasl_server.host)

    def test_gssapi_qop_auth_int_wrap_unwrap(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="GSSAPI",
            qops=[QOP.AUTH_INT],
        )
        with gsasl_server.connect() as session:
            session.authenticate(client, host=gsasl_server.host, qop_mask=2)
            assert client.complete is True
            assert client.qop == QOP.AUTH_INT
            echoed = session.wrap_echo(client, b"integrity-protected-payload")
            assert echoed == b"ECHO:integrity-protected-payload"

    def test_gssapi_qop_auth_conf_wrap_unwrap(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="GSSAPI",
            qops=[QOP.AUTH_CONF],
        )
        with gsasl_server.connect() as session:
            session.authenticate(client, host=gsasl_server.host, qop_mask=4)
            assert client.complete is True
            assert client.qop == QOP.AUTH_CONF
            echoed = session.wrap_echo(client, b"confidential-payload")
            assert echoed == b"ECHO:confidential-payload"

    def test_gssapi_qop_auth_conf_rejects_unencrypted_server_reply(self, gsasl_server):
        client = gsasl_server.get_client(
            mechanism="GSSAPI",
            qops=[QOP.AUTH_CONF],
        )
        with gsasl_server.connect() as session:
            session.authenticate(client, host=gsasl_server.host, qop_mask=4)
            assert client.complete is True
            with pytest.raises(
                Exception,
                match="confidentiality requested, but not honored by the server",
            ):
                session.wrap_echo(client, b"secret", force_conf=0)


class TestServerRestartResilience:
    """Verify the network-namespace holder keeps ports alive across restarts."""

    def test_stop_and_start_gsasl_service(self, gsasl_server):
        gsasl_server.stop("gsasl")
        gsasl_server.start("gsasl")
        client = gsasl_server.get_client(
            mechanism="PLAIN",
            username="sasluser",
            password="saslpass",
        )
        with gsasl_server.connect() as session:
            session.authenticate(client)
            assert client.complete is True
