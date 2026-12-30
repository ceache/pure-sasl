"""Unit tests for the pure-sasl integration test harness (offline, no Docker)."""

from __future__ import annotations

import os
import pathlib
from typing import Any
import unittest.mock as mock

import pytest

from puresasl import SASLProtocolException
from tests.integ import common, fixtures


def _env_snapshot(keys):
    return {k: os.environ.get(k) for k in keys}


def _env_restore(snapshot):
    for k, v in snapshot.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def _call_fixture(fn, *args, **kwargs):
    raw = getattr(fn, "__wrapped__", fn)
    return raw(*args, **kwargs)


class _FakeMarker:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.args = args
        self.kwargs = kwargs


class _FakeItem:
    def __init__(self, markers: dict[str, _FakeMarker] | None = None) -> None:
        self._markers = markers or {}
        self.added_markers: list[Any] = []

    def get_closest_marker(self, name: str) -> _FakeMarker | None:
        return self._markers.get(name)

    def add_marker(self, marker: Any) -> None:
        self.added_markers.append(marker)


class TestResolveComposeFiles:
    """Compose overlay selection and mapping consistency."""

    _BASE = "docker-compose.base.yml"
    _CAPTURE = "docker-compose.features-capture.yml"

    def test_plain(self):
        assert common.resolve_compose_files(
            common.SASLAuthMode.PLAIN, (common.SASLFeature.STANDARD,)
        ) == [self._BASE]

    @pytest.mark.parametrize(
        "auth,overlay",
        [
            (common.SASLAuthMode.TLS, "docker-compose.auth-tls.yml"),
            (common.SASLAuthMode.GSSAPI, "docker-compose.auth-gssapi.yml"),
        ],
    )
    def test_auth_overlays(self, auth, overlay):
        assert common.resolve_compose_files(auth, (common.SASLFeature.STANDARD,)) == [
            self._BASE,
            overlay,
        ]

    def test_capture_overlay(self):
        assert common.resolve_compose_files(
            common.SASLAuthMode.PLAIN, (common.SASLFeature.CAPTURE,)
        ) == [self._BASE, self._CAPTURE]

    def test_auth_and_capture_combo(self):
        assert common.resolve_compose_files(
            common.SASLAuthMode.TLS,
            (common.SASLFeature.STANDARD, common.SASLFeature.CAPTURE),
        ) == [self._BASE, "docker-compose.auth-tls.yml", self._CAPTURE]


class TestResolveAxisOptions:
    """CLI option and environment fallback resolution."""

    def test_defaults(self):
        auth, features, env = common.resolve_axis_options(None, None, {})
        assert auth is common.SASLAuthMode.PLAIN
        assert features == (common.SASLFeature.STANDARD,)
        assert env["PURESASL_TESTING_AUTH"] == "plain"
        assert env["PURESASL_TESTING_FEATURES"] == "standard"
        assert env["PURESASL_TESTING_CAPTURE_KEYLOG"] == ""

    def test_cli_overrides_env(self):
        auth, features, env = common.resolve_axis_options(
            "tls",
            "standard,capture",
            {
                "PURESASL_TESTING_AUTH": "plain",
                "PURESASL_TESTING_FEATURES": "standard",
            },
        )
        assert auth is common.SASLAuthMode.TLS
        assert features == (
            common.SASLFeature.STANDARD,
            common.SASLFeature.CAPTURE,
        )
        assert env["PURESASL_TESTING_CAPTURE_KEYLOG"] == "/logs/tls-secrets.log"

    def test_env_fallback(self):
        auth, features, env = common.resolve_axis_options(
            None,
            None,
            {
                "SASL_AUTH": "gssapi",
                "SASL_FEATURES": "capture",
            },
        )
        assert auth is common.SASLAuthMode.GSSAPI
        assert features == (common.SASLFeature.CAPTURE,)
        assert env["PURESASL_TESTING_CAPTURE_KEYLOG"] == "/logs/tls-secrets.log"


class TestEvaluateAxisMarkers:
    """Marker evaluation for sasl_auth and sasl_features."""

    def test_unmarked_runs_everywhere(self):
        item = _FakeItem()
        assert (
            common._evaluate_axis_markers(
                item,
                common.SASLAuthMode.PLAIN,
                (common.SASLFeature.STANDARD,),
            )
            is None
        )

    def test_sasl_auth_allowed_mismatch(self):
        item = _FakeItem({"sasl_auth": _FakeMarker("tls", "gssapi")})
        reason = common._evaluate_axis_markers(
            item,
            common.SASLAuthMode.PLAIN,
            (common.SASLFeature.STANDARD,),
        )
        assert reason is not None
        assert "Requires auth in ['gssapi', 'tls']" in reason

    def test_sasl_auth_skip_match(self):
        item = _FakeItem({"sasl_auth": _FakeMarker(skip=("plain",))})
        reason = common._evaluate_axis_markers(
            item,
            common.SASLAuthMode.PLAIN,
            (common.SASLFeature.STANDARD,),
        )
        assert reason == "Incompatible with auth plain"

    def test_sasl_features_require_and_skip(self):
        item = _FakeItem(
            {"sasl_features": _FakeMarker(require=["capture"], skip=["standard"])}
        )
        reason = common._evaluate_axis_markers(
            item,
            common.SASLAuthMode.PLAIN,
            (common.SASLFeature.STANDARD,),
        )
        assert reason is not None
        assert "Missing required feature(s): ['capture']" in reason
        assert "Incompatible with active feature(s): ['standard']" in reason


class TestDaemonMountPath:
    """Windows WSL2 TCP daemon mount path translation."""

    def test_posix_unchanged_on_posix(self):
        p = pathlib.Path("/tmp/work")
        assert (
            common._daemon_mount_path(
                p, os_name="posix", docker_host="tcp://localhost:2375"
            )
            == "/tmp/work"
        )

    def test_windows_drive_translated_over_tcp(self):
        class _FakeWinPath:
            def as_posix(self) -> str:
                return "D:/a/pure-sasl/work"

        assert (
            common._daemon_mount_path(
                _FakeWinPath(),  # type: ignore[arg-type]
                os_name="nt",
                docker_host="tcp://127.0.0.1:2375",
            )
            == "/mnt/d/a/pure-sasl/work"
        )

    def test_windows_named_pipe_unchanged(self):
        class _FakeWinPath:
            def as_posix(self) -> str:
                return "C:/Users/runner/work"

        assert (
            common._daemon_mount_path(
                _FakeWinPath(),  # type: ignore[arg-type]
                os_name="nt",
                docker_host="npipe:////./pipe/docker_engine",
            )
            == "C:/Users/runner/work"
        )


class TestTlsKeylogAssembly:
    """Teardown TLS keylog assembly."""

    def test_no_capture_returns_none(self, tmp_path):
        assert (
            common._assemble_tls_keylog(
                tmp_path,
                common.SASLAuthMode.TLS,
                (common.SASLFeature.STANDARD,),
            )
            is None
        )

    def test_capture_plain_returns_none(self, tmp_path):
        assert (
            common._assemble_tls_keylog(
                tmp_path,
                common.SASLAuthMode.PLAIN,
                (common.SASLFeature.CAPTURE,),
            )
            is None
        )

    def test_assembles_keylog_and_certs(self, tmp_path):
        workdir = tmp_path / "work"
        (workdir / "logs" / "gsasl").mkdir(parents=True)
        (workdir / "logs" / "gsasl" / "tls-secrets.log").write_bytes(
            b"CLIENT_HANDSHAKE_TRAFFIC_SECRET 1\n"
        )
        certs = workdir / "certs"
        (certs / "server").mkdir(parents=True)
        (certs / "server" / "server.pem").write_bytes(b"SERVER")
        (certs / "cacert.pem").write_bytes(b"CA")

        emitted = common._assemble_tls_keylog(
            workdir, common.SASLAuthMode.TLS, (common.SASLFeature.CAPTURE,)
        )
        assert emitted is not None
        keylog = workdir / "captures" / "tls" / "gsasl-secrets.log"
        assert keylog.exists()
        assert b"CLIENT_HANDSHAKE_TRAFFIC_SECRET" in keylog.read_bytes()
        assert (workdir / "captures" / "tls" / "server-cert.pem").is_file()
        assert (workdir / "captures" / "tls" / "ca.pem").is_file()
        assert emitted[0] == keylog
        assert len(emitted) == 3

    def test_empty_keylog_no_certs_returns_none(self, tmp_path):
        workdir = tmp_path / "work"
        workdir.mkdir()
        assert (
            common._assemble_tls_keylog(
                workdir, common.SASLAuthMode.TLS, (common.SASLFeature.CAPTURE,)
            )
            is None
        )


class _FakePublisher:
    def __init__(self, protocol, port, url):
        self.Protocol = protocol
        self.PublishedPort = port
        self._url = url

    def normalize(self):
        return type("N", (), {"URL": self._url})()


class _FakeKdcCompose:
    def __init__(self, publishers):
        self._publishers = publishers

    def get_container(self, name):
        assert name == "kdc"
        return type("C", (), {"Publishers": self._publishers})()


class TestExportKrb5ClientEnv:
    """KDC host resolution + host-side kinit."""

    _KEYS = ("KRB5_CONFIG", "KRB5_CLIENT_KTNAME", "KRB5CCNAME")

    def _env(self, workdir):
        return common.PureSaslEnv(
            workdir=workdir,
            auth=common.SASLAuthMode.GSSAPI,
            features=(common.SASLFeature.STANDARD,),
        )

    def _kinit(self, rc=0):
        def fake_run(cmd, **kwargs):
            assert cmd[0] == "kinit"
            return type("P", (), {"returncode": rc})()

        return fake_run

    def test_success_wildcard_host_rewritten(self, tmp_path, monkeypatch):
        snapshot = _env_snapshot(self._KEYS)
        try:
            publisher = _FakePublisher("tcp", 16888, "0.0.0.0")
            monkeypatch.setattr(common.subprocess, "run", self._kinit(0))
            common._export_krb5_client_env(
                self._env(tmp_path), _FakeKdcCompose([publisher])
            )
            assert os.environ["KRB5_CONFIG"] == str(tmp_path / "krb5.client.conf")
            assert os.environ["KRB5_CLIENT_KTNAME"] == str(
                tmp_path / "keytabs" / "client.keytab"
            )
            assert os.environ["KRB5CCNAME"] == (
                f"FILE:{tmp_path / ('krb5cc-' + str(os.getpid()))}"
            )
            conf = (tmp_path / "krb5.client.conf").read_text()
            assert "kdc = 127.0.0.1:16888" in conf
        finally:
            _env_restore(snapshot)

    def test_only_udp_publisher_raises(self, tmp_path, monkeypatch):
        snapshot = _env_snapshot(self._KEYS)
        try:
            publisher = _FakePublisher("udp", 16888, "0.0.0.0")
            monkeypatch.setattr(common.subprocess, "run", self._kinit(0))
            with pytest.raises(RuntimeError, match="no TCP publisher"):
                common._export_krb5_client_env(
                    self._env(tmp_path), _FakeKdcCompose([publisher])
                )
        finally:
            _env_restore(snapshot)

    def test_kinit_failure_raises(self, tmp_path, monkeypatch):
        snapshot = _env_snapshot(self._KEYS)
        try:
            publisher = _FakePublisher("tcp", 16888, "127.0.0.1")
            monkeypatch.setattr(common.subprocess, "run", self._kinit(1))
            with pytest.raises(RuntimeError, match="kinit failed"):
                common._export_krb5_client_env(
                    self._env(tmp_path), _FakeKdcCompose([publisher])
                )
        finally:
            _env_restore(snapshot)


class TestGsaslServerAndSession:
    """GsaslServer and GsaslSession unit tests."""

    def _server(self, auth=common.SASLAuthMode.PLAIN, tls_port=None):
        fake_compose = type(
            "Compose",
            (),
            {
                "docker_compose_command": lambda self: ["docker", "compose"],
                "context": "/tmp/compose",
            },
        )()
        return common.GsaslServer(
            host="127.0.0.1",
            plain_port=2443,
            tls_port=tls_port,
            compose=fake_compose,  # type: ignore[arg-type]
            workdir=pathlib.Path("/tmp"),
            auth=auth,
            features=(common.SASLFeature.STANDARD,),
        )

    def test_port_selection(self):
        assert self._server(common.SASLAuthMode.PLAIN).port == 2443
        assert self._server(common.SASLAuthMode.TLS, tls_port=12444).port == 12444

    def test_get_client_options(self):
        srv = self._server(common.SASLAuthMode.PLAIN)
        client = srv.get_client(mechanism="PLAIN", username="u", password="p")
        assert client.host == "127.0.0.1"
        assert client.service == "gsasl"
        assert client.mechanism == "PLAIN"

    def test_stop_and_start_services(self, monkeypatch):
        calls = []
        monkeypatch.setattr(
            common.subprocess,
            "run",
            lambda cmd, **kw: calls.append((cmd, kw.get("cwd"))),
        )
        monkeypatch.setattr(
            common.GsaslServer, "_wait_service_exited", lambda *a, **kw: None
        )
        monkeypatch.setattr(
            common.GsaslServer, "_wait_service_healthy", lambda *a, **kw: None
        )
        srv = self._server()
        srv.stop("gsasl")
        srv.start("gsasl")
        assert calls == [
            (["docker", "compose", "stop", "gsasl-service"], "/tmp/compose"),
            (["docker", "compose", "start", "gsasl-service"], "/tmp/compose"),
        ]

    def test_session_mechlist_and_auth_error(self):
        lines = [b"PONG\n", b"MECHS ANONYMOUS PLAIN\n", b"ERR 31 bad_auth\n", b"BYE\n"]
        fake_sock = mock.MagicMock()
        fake_sock.makefile.side_effect = [
            mock.MagicMock(readline=mock.MagicMock(side_effect=lines)),
            mock.MagicMock(),
        ]
        with common.GsaslSession(fake_sock) as sess:
            assert sess.ping() is True
            assert sess.mechlist() == ["ANONYMOUS", "PLAIN"]
            srv = self._server()
            client = srv.get_client(mechanism="PLAIN", username="u", password="p")
            with pytest.raises(SASLProtocolException, match="ERR 31"):
                sess.authenticate(client)


class TestFixturesHooks:
    """Unit tests for pytest hooks in tests.integ.fixtures."""

    def test_pytest_configure_registers_markers(self):
        lines = []
        cfg = type(
            "Cfg", (), {"addinivalue_line": lambda self, k, v: lines.append((k, v))}
        )()
        fixtures.pytest_configure(cfg)  # type: ignore[arg-type]
        assert len(lines) == 2
        assert lines[0][1].startswith("sasl_auth")
        assert lines[1][1].startswith("sasl_features")

    def test_sasl_client_fixture_disposes(self):
        srv = TestGsaslServerAndSession()._server()
        gen = _call_fixture(fixtures.sasl_client, srv)
        client = next(gen)
        assert client.host == "127.0.0.1"
        with pytest.raises(StopIteration):
            next(gen)

    def test_collection_modifyitems_does_not_mutate_environ(self, monkeypatch):
        for var in (
            "PURESASL_TESTING_AUTH",
            "PURESASL_TESTING_FEATURES",
            "PURESASL_TESTING_CAPTURE_KEYLOG",
            "SASL_AUTH",
            "SASL_FEATURES",
        ):
            monkeypatch.delenv(var, raising=False)
        cfg = type(
            "Cfg",
            (),
            {
                "getoption": lambda self, name: (
                    "gssapi" if name == "--sasl-auth" else "capture"
                )
            },
        )()
        fixtures.pytest_collection_modifyitems(None, cfg, [])  # type: ignore[arg-type]
        assert "PURESASL_TESTING_AUTH" not in os.environ
        assert "PURESASL_TESTING_FEATURES" not in os.environ
        assert "PURESASL_TESTING_CAPTURE_KEYLOG" not in os.environ

    def test_resolve_gsasl_endpoints_plain_and_tls(self):
        fake_compose = type(
            "Compose",
            (),
            {
                "get_service_port": lambda self, svc, port: (
                    32443 if port == 2443 else 32444
                ),
                "get_service_host": lambda self, svc, port: "0.0.0.0",
            },
        )()
        plain = common._resolve_gsasl_endpoints(
            fake_compose,
            common.SASLAuthMode.PLAIN,  # type: ignore[arg-type]
        )
        assert plain == common._GsaslEndpoints(
            host="127.0.0.1", plain_port=32443, tls_port=None
        )
        tls = common._resolve_gsasl_endpoints(
            fake_compose,
            common.SASLAuthMode.TLS,  # type: ignore[arg-type]
        )
        assert tls == common._GsaslEndpoints(
            host="127.0.0.1", plain_port=32443, tls_port=32444
        )

    def test_gsasl_server_session_exports_krb5_once(self, monkeypatch, tmp_path):
        calls = []
        fake_compose = type(
            "Compose",
            (),
            {
                "get_service_port": lambda self, svc, port: (
                    32443 if port == 2443 else 32444
                ),
                "get_service_host": lambda self, svc, port: "localhost",
            },
        )()
        env = common.PureSaslEnv(workdir=tmp_path, auth=common.SASLAuthMode.GSSAPI)
        monkeypatch.setattr(
            common, "_export_krb5_client_env", lambda e, c: calls.append((e, c))
        )
        endpoints = _call_fixture(fixtures.gsasl_server_session, fake_compose, env)
        assert endpoints == common._GsaslEndpoints(
            host="127.0.0.1", plain_port=32443, tls_port=32444
        )
        assert len(calls) == 1
