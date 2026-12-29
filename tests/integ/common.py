"""Business logic for the pure-sasl Docker Compose integration test harness.

Modeled on ``kazoo.testing.common`` from python-zk/kazoo#802. All axis
resolution, compose overlay selection, marker evaluation, Docker/WSL2 mount
path translation, KDC host environment setup, TLS keylog assembly, and client
session helpers live here so they can be unit-tested offline without a running
Docker daemon.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from enum import Enum
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import time
from typing import TYPE_CHECKING, Any

import pytest

from puresasl import SASLProtocolException
from puresasl.client import SASLClient

if TYPE_CHECKING:
    from testcontainers.compose import DockerCompose
else:

    class DockerCompose:
        pass


class SASLAuthMode(str, Enum):
    """Authentication flavor axis for the integration test stack."""

    PLAIN = "plain"
    TLS = "tls"
    GSSAPI = "gssapi"


class SASLFeature(str, Enum):
    """Feature axis for the integration test stack."""

    STANDARD = "standard"
    CAPTURE = "capture"


_COMPOSE_BASE = "docker-compose.base.yml"
_COMPOSE_CAPTURE = "docker-compose.features-capture.yml"


def resolve_compose_files(
    auth: SASLAuthMode,
    features: tuple[SASLFeature, ...],
) -> list[str]:
    """Return the ordered compose overlay files for the active axis."""
    compose_files = [_COMPOSE_BASE]
    if auth is not SASLAuthMode.PLAIN:
        overlay = auth.value.replace("_", "-")
        compose_files.append(f"docker-compose.auth-{overlay}.yml")
    if SASLFeature.CAPTURE in features:
        compose_files.append(_COMPOSE_CAPTURE)
    return compose_files


def resolve_axis_options(
    auth_opt: str | None,
    features_opt: str | None,
    environ: dict[str, str],
) -> tuple[
    SASLAuthMode,
    tuple[SASLFeature, ...],
    dict[str, str],
]:
    """Resolve the testing axes from CLI options and environment variables."""
    auth = SASLAuthMode(
        auth_opt
        or environ.get("PURESASL_TESTING_AUTH")
        or environ.get("SASL_AUTH", SASLAuthMode.PLAIN.value)
    )
    features = tuple(
        SASLFeature(f.strip())
        for f in (
            features_opt
            or environ.get("PURESASL_TESTING_FEATURES")
            or environ.get("SASL_FEATURES", SASLFeature.STANDARD.value)
        ).split(",")
        if f.strip()
    )

    env_updates = {
        "PURESASL_TESTING_AUTH": auth.value,
        "PURESASL_TESTING_FEATURES": ",".join(f.value for f in features),
        "PURESASL_TESTING_CAPTURE_KEYLOG": "",
    }
    if SASLFeature.CAPTURE in features and auth in (
        SASLAuthMode.TLS,
        SASLAuthMode.GSSAPI,
    ):
        env_updates["PURESASL_TESTING_CAPTURE_KEYLOG"] = "/logs/tls-secrets.log"

    return auth, features, env_updates


def _resolve_axis_options(
    pytestconfig: pytest.Config,
    *,
    export_env: bool = True,
) -> tuple[SASLAuthMode, tuple[SASLFeature, ...]]:
    """Resolve the axes from pytest options, falling back to env vars."""
    auth, features, env_updates = resolve_axis_options(
        pytestconfig.getoption("--sasl-auth"),
        pytestconfig.getoption("--sasl-features"),
        dict(os.environ),
    )
    if export_env:
        os.environ.update(env_updates)
    return auth, features


def _evaluate_axis_markers(
    item: pytest.Item,
    auth: SASLAuthMode,
    features: tuple[SASLFeature, ...],
) -> str | None:
    """Evaluate the sasl_auth and sasl_features markers on a test item.

    Returns an actionable skip reason string, or ``None`` when the item is
    compatible with the active run configuration.
    """
    reasons: list[str] = []

    marker = item.get_closest_marker("sasl_auth")
    if marker:
        allowed = marker.args or ()
        skip = marker.kwargs.get("skip") or ()
        if allowed and auth.value not in allowed:
            reasons.append(f"Requires auth in {sorted(allowed)} (active: {auth.value})")
        if auth.value in skip:
            reasons.append(f"Incompatible with auth {auth.value}")

    marker = item.get_closest_marker("sasl_features")
    if marker:
        require = marker.kwargs.get("require") or ()
        skip_features = marker.kwargs.get("skip") or ()
        active = {f.value for f in features}
        missing = [f for f in require if f not in active]
        if missing:
            reasons.append(f"Missing required feature(s): {missing}")
        incompatible = [f for f in skip_features if f in active]
        if incompatible:
            reasons.append(f"Incompatible with active feature(s): {incompatible}")

    return "; ".join(reasons) if reasons else None


@dataclass(frozen=True)
class _GsaslEndpoints:
    """Immutable host and published port endpoints for a compose session."""

    host: str
    plain_port: int
    tls_port: int | None = None


def _resolve_gsasl_endpoints(
    docker_compose: "DockerCompose",
    auth: SASLAuthMode,
) -> _GsaslEndpoints:
    """Resolve published host/ports for the running gsasl holder container."""
    raw_plain = docker_compose.get_service_port("gsasl", 2443)
    if raw_plain is None:
        raise RuntimeError("Failed to resolve gsasl service port 2443")
    plain_port = int(raw_plain)

    tls_port: int | None = None
    if auth in (SASLAuthMode.TLS, SASLAuthMode.GSSAPI):
        raw_tls = docker_compose.get_service_port("gsasl", 2444)
        if raw_tls is None:
            raise RuntimeError("Failed to resolve gsasl TLS service port 2444")
        tls_port = int(raw_tls)

    host = str(docker_compose.get_service_host("gsasl", 2443))
    if not host or host in ("0.0.0.0", "::", "::1", "localhost"):
        host = "127.0.0.1"

    return _GsaslEndpoints(host=host, plain_port=plain_port, tls_port=tls_port)


@dataclass(frozen=True)
class PureSaslEnv:
    """Resolved session configuration: work dir, auth, features."""

    workdir: pathlib.Path
    auth: SASLAuthMode = SASLAuthMode.PLAIN
    features: tuple[SASLFeature, ...] = (SASLFeature.STANDARD,)


class GsaslSession:
    """Client connection to the containerized libgsasl test server."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self._rfile = sock.makefile("rb")
        self._wfile = sock.makefile("wb")

    def _send_line(self, line: str) -> str:
        self._wfile.write((line + "\n").encode("utf-8"))
        self._wfile.flush()
        raw = self._rfile.readline()
        if not raw:
            raise SASLProtocolException("Connection closed by server")
        return raw.decode("utf-8", errors="replace").rstrip("\r\n")

    def ping(self) -> bool:
        return self._send_line("PING") == "PONG"

    def mechlist(self) -> list[str]:
        resp = self._send_line("MECHLIST")
        if not resp.startswith("MECHS "):
            raise SASLProtocolException(f"Unexpected MECHLIST response: {resp}")
        return [m for m in resp[6:].split(" ") if m]

    def authenticate(
        self,
        sasl_client: SASLClient,
        **server_opts: Any,
    ) -> bytes:
        """Drive a full SASL handshake between ``sasl_client`` and the server."""
        mech = getattr(sasl_client, "_chosen_mech", None)
        if mech is None:
            raise SASLProtocolException("SASLClient has no chosen mechanism")
        mech_name = mech.name
        opt_tokens = [f"{k}={v}" for k, v in server_opts.items()]
        auth_cmd = " ".join(["AUTH", mech_name, *opt_tokens])
        resp = self._send_line(auth_cmd)

        while True:
            if resp == "NEED_STEP":
                client_out = sasl_client.process(None)
                b64_out = (
                    base64.b64encode(client_out).decode("ascii") if client_out else ""
                )
                resp = self._send_line(
                    f"STEP {b64_out}".rstrip() if b64_out else "STEP"
                )
            elif resp.startswith("CHALLENGE"):
                b64_chal = resp[10:].strip()
                chal = base64.b64decode(b64_chal.encode("ascii")) if b64_chal else b""
                client_out = sasl_client.process(chal)
                b64_out = (
                    base64.b64encode(client_out).decode("ascii") if client_out else ""
                )
                resp = self._send_line(
                    f"STEP {b64_out}".rstrip() if b64_out else "STEP"
                )
            elif resp.startswith("OK"):
                b64_final = resp[3:].strip()
                final_bytes = (
                    base64.b64decode(b64_final.encode("ascii")) if b64_final else b""
                )
                if final_bytes and not sasl_client.complete:
                    sasl_client.process(final_bytes)
                return final_bytes
            elif resp.startswith("ERR"):
                raise SASLProtocolException(f"Server rejected authentication: {resp}")
            else:
                raise SASLProtocolException(f"Unexpected server response: {resp}")

    def wrap_echo(
        self,
        sasl_client: SASLClient,
        payload: bytes,
        force_conf: int | None = None,
    ) -> bytes:
        """Send a SASL-wrapped payload to the server and unwrap its echo."""
        wrapped = sasl_client.wrap(payload)
        b64 = base64.b64encode(wrapped).decode("ascii")
        cmd = f"WRAP_ECHO {b64}"
        if force_conf is not None:
            cmd += f" force_conf={force_conf}"
        resp = self._send_line(cmd)
        if not resp.startswith("WRAPPED"):
            raise SASLProtocolException(f"WRAP_ECHO failed: {resp}")
        b64_reply = resp[8:].strip()
        raw_reply = base64.b64decode(b64_reply.encode("ascii")) if b64_reply else b""
        return sasl_client.unwrap(raw_reply)

    def close(self) -> None:
        try:
            self._send_line("QUIT")
        except Exception:
            pass
        for handle in (self._rfile, self._wfile, self.sock):
            try:
                handle.close()
            except Exception:
                pass

    def __enter__(self) -> GsaslSession:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


@dataclass(frozen=True)
class GsaslServer:
    """A running compose-backed GNU SASL server stack."""

    host: str
    plain_port: int
    compose: "DockerCompose"
    workdir: pathlib.Path
    tls_port: int | None = None
    auth: SASLAuthMode = SASLAuthMode.PLAIN
    features: tuple[SASLFeature, ...] = (SASLFeature.STANDARD,)

    @property
    def port(self) -> int:
        """Return the primary port for the active authentication mode."""
        if (
            self.auth in (SASLAuthMode.TLS, SASLAuthMode.GSSAPI)
            and self.tls_port is not None
        ):
            return self.tls_port
        return self.plain_port

    def _client_implied_options(self) -> dict[str, Any]:
        """SASLClient options implied by the active auth axis."""
        opts: dict[str, Any] = {
            "host": self.host,
            "service": "gsasl",
        }
        if self.auth is SASLAuthMode.GSSAPI:
            opts["mechanism"] = "GSSAPI"
        return opts

    def get_client(self, **kwargs: Any) -> SASLClient:
        """Create a SASLClient configured for this server."""
        for key, value in self._client_implied_options().items():
            kwargs.setdefault(key, value)
        return SASLClient(**kwargs)

    def create_ssl_context(self, with_client_cert: bool = True) -> ssl.SSLContext:
        """Create a client SSLContext trusting the certgen CA."""
        certs = self.workdir / "certs" / "client"
        ca_file = certs / "cacert.pem"
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_file))
        if with_client_cert:
            client_pem = certs / "client.pem"
            ctx.load_cert_chain(certfile=str(client_pem), keyfile=str(client_pem))
        return ctx

    def connect(
        self,
        use_tls: bool | None = None,
        with_client_cert: bool = True,
        timeout: float = 10.0,
    ) -> GsaslSession:
        """Open a TCP or TLS session to the gsasl test server."""
        if use_tls is None:
            use_tls = (
                self.auth in (SASLAuthMode.TLS, SASLAuthMode.GSSAPI)
                and self.tls_port is not None
            )
        target_port = self.tls_port if use_tls else self.plain_port
        if target_port is None:
            raise RuntimeError("TLS port is not available on the plain axis")

        raw_sock = socket.create_connection((self.host, target_port), timeout=timeout)
        if use_tls:
            ssl_ctx = self.create_ssl_context(with_client_cert=with_client_cert)
            sock: socket.socket = ssl_ctx.wrap_socket(
                raw_sock, server_hostname=self.host
            )
        else:
            sock = raw_sock
        return GsaslSession(sock)

    def _run_compose(self, *args: str) -> None:
        """Run a ``docker compose`` command against this server's stack."""
        subprocess.run(
            [*self.compose.docker_compose_command(), *args],
            cwd=str(self.compose.context),
            check=True,
        )

    def _wait_service_exited(self, service: str, timeout: float = 30.0) -> None:
        """Wait until the specified compose service reaches 'exited' state."""
        if self.compose is None or not hasattr(self.compose, "get_container"):
            return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                container = self.compose.get_container(service, include_all=True)
                if getattr(container, "State", "").lower() == "exited":
                    return
            except Exception:
                pass
            time.sleep(0.2)
        raise RuntimeError(
            f"Service '{service}' did not exit within {timeout} seconds."
        )

    def _wait_service_healthy(self, service: str, timeout: float = 60.0) -> None:
        """Wait until the specified compose service reaches 'healthy' state."""
        if self.compose is None or not hasattr(self.compose, "get_container"):
            return
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                container = self.compose.get_container(service)
                if getattr(container, "Health", "") == "healthy":
                    return
            except Exception:
                pass
            time.sleep(0.2)
        raise RuntimeError(
            f"Service '{service}' did not reach 'healthy' state within "
            f"{timeout} seconds."
        )

    @staticmethod
    def _process_service(name: str) -> str:
        """Map the holder service name to the process service name."""
        if name == "gsasl":
            return "gsasl-service"
        return name

    def stop(self, name: str = "gsasl") -> None:
        """Stop the gsasl server process and wait until exited."""
        service = self._process_service(name)
        self._run_compose("stop", service)
        self._wait_service_exited(service)

    def start(self, name: str = "gsasl") -> None:
        """Start the gsasl server process and wait until healthy."""
        service = self._process_service(name)
        self._run_compose("start", service)
        self._wait_service_healthy(service)


_COMPOSE_HANDLE: "DockerCompose | None" = None


def set_compose_handle(compose: "DockerCompose | None") -> None:
    """Record (or clear) the running compose stack for dump_server_logs."""
    global _COMPOSE_HANDLE
    _COMPOSE_HANDLE = compose


def _ensure_docker_available(context: str) -> None:
    """Fail fast if docker compose is unavailable."""
    try:
        subprocess.run(
            ["docker", "compose", "version"],
            cwd=context,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        raise RuntimeError(
            "The 'docker' CLI was not found on PATH; the pure-sasl integration "
            "tests require a Docker Engine with the Compose v2 plugin "
            "(see https://docs.docker.com/compose/install/)."
        ) from None
    except subprocess.CalledProcessError:
        raise RuntimeError(
            "`docker compose version` failed; the Compose v2 plugin is "
            "required (Compose v2.12+ for `up --wait`)."
        ) from None

    try:
        subprocess.run(
            ["docker", "info"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (FileNotFoundError, subprocess.CalledProcessError):
        raise RuntimeError(
            "`docker info` failed; is the Docker daemon running? The pure-sasl "
            "integration tests require a running Docker Engine."
        ) from None
    _ensure_linux_docker_backend()


def _daemon_mount_path(
    path: pathlib.Path,
    os_name: str = os.name,
    docker_host: str = os.environ.get("DOCKER_HOST", ""),
) -> str:
    """Return ``path`` as a bind-mount source the docker daemon can see."""
    posix = path.as_posix()
    host = docker_host
    if os_name == "nt" and host.startswith(("tcp://", "http://")):
        drive = re.match(r"^([A-Za-z]):(/.+)$", posix)
        if drive:
            return f"/mnt/{drive.group(1).lower()}{drive.group(2)}"
    return posix


def _ensure_linux_docker_backend() -> None:
    """Skip (never fail) when the docker daemon is not a Linux backend."""
    try:
        ostype = subprocess.run(
            ["docker", "info", "--format", "{{.OSType}}"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (FileNotFoundError, subprocess.CalledProcessError):
        return
    if ostype and ostype.lower() != "linux":
        pytest.skip(
            f"docker engine OSType is {ostype!r}, not 'linux': the "
            "pure-sasl test images are linux-only, so the integration suite "
            "cannot run against a Windows-container docker backend. "
            "Run these tests with Docker Desktop (Linux containers) or a "
            "Linux Docker Engine."
        )


def _build_capture_images(compose: "DockerCompose", context: str) -> None:
    """Build the in-repo compose images before the stack starts."""
    cmd = [*compose.docker_compose_command(), "build"]
    try:
        subprocess.run(
            cmd,
            cwd=context,
            check=True,
            capture_output=True,
        )
    except subprocess.CalledProcessError as exc:
        details = exc.stderr.decode("utf-8", "replace").strip() or (
            exc.stdout.decode("utf-8", "replace").strip()
        )
        raise RuntimeError(
            "capture: in-repo image build failed before the stack started "
            f"({details or exc}). Check Docker network/registry reachability "
            "for dockerfiles/capture (apk tshark)."
        ) from exc


def dump_server_logs(compose: "DockerCompose | None" = None) -> None:
    """Dump stdout/stderr of gsasl-service to aid failure diagnosis."""
    if compose is None:
        compose = _COMPOSE_HANDLE
    if compose is None:
        return

    for service in ("gsasl-service",):
        try:
            stdout, stderr = compose.get_logs(service)
        except Exception as exc:
            print(f"\n[puresasl] failed to fetch logs for {service}: {exc!r}")
            continue
        for label, stream in (("stdout", stdout), ("stderr", stderr)):
            text = stream if isinstance(stream, str) else str(stream)
            print(f"\n===== {service} {label} =====")
            print(text)


def _assemble_tls_keylog(
    workdir: pathlib.Path,
    auth: SASLAuthMode,
    features: tuple[SASLFeature, ...],
) -> list[pathlib.Path] | None:
    """Assemble TLS keylog + context certs into ``captures/tls/``."""
    if SASLFeature.CAPTURE not in features or auth not in (
        SASLAuthMode.TLS,
        SASLAuthMode.GSSAPI,
    ):
        return None

    tls_dir = workdir / "captures" / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)

    keylog = tls_dir / "gsasl-secrets.log"
    with keylog.open("wb") as out:
        node_log = workdir / "logs" / "gsasl" / "tls-secrets.log"
        if node_log.is_file() and node_log.stat().st_size:
            out.write(node_log.read_bytes())
            out.write(b"\n")

    emitted: list[pathlib.Path] = []
    copies = {
        workdir / "certs" / "server" / "server.pem": "server-cert.pem",
        workdir / "certs" / "cacert.pem": "ca.pem",
    }
    for source, name in copies.items():
        if source.is_file():
            destination = tls_dir / name
            shutil.copyfile(source, destination)
            emitted.append(destination)

    if keylog.stat().st_size:
        emitted.insert(0, keylog)
    if emitted:
        return emitted
    return None


def _write_host_krb5_conf(
    workdir: pathlib.Path,
    kdc_host: str,
    kdc_port: int,
    udp_port: int | None = None,
) -> pathlib.Path:
    """Write a host-view ``krb5.conf`` pointing at the published KDC port."""
    host_krb5 = workdir / "krb5.client.conf"
    kdc_lines = []
    if udp_port is not None and udp_port != kdc_port:
        kdc_lines.append(f"  kdc = {kdc_host}:{udp_port}\n")
    kdc_lines.append(f"  kdc = {kdc_host}:{kdc_port}\n")
    host_krb5.write_text(
        f"[libdefaults]\n"
        f" default_realm = EXAMPLE.ORG\n"
        f" dns_lookup_realm = false\n"
        f" rdns = false\n"
        f"[realms]\n"
        f" EXAMPLE.ORG = {{\n"
        f"{''.join(kdc_lines)}"
        f" }}\n",
        encoding="utf-8",
    )
    return host_krb5


def _export_krb5_client_env(
    docker_env: PureSaslEnv,
    docker_compose: "DockerCompose",
) -> None:
    """Export the client-side Kerberos environment for the gssapi axis."""
    from testcontainers.compose import PublishedPortModel

    container = docker_compose.get_container("kdc")
    publishers: list[PublishedPortModel] = container.Publishers  # type: ignore[assignment]
    tcp = [p for p in publishers if (p.Protocol or "").lower() == "tcp"]
    if not tcp:
        raise RuntimeError(
            "gssapi: no TCP publisher found for the KDC service; "
            "is docker-compose.auth-gssapi.yml being used?"
        )
    kdc_port = tcp[0].PublishedPort
    if kdc_port is None:
        raise RuntimeError("gssapi: KDC published port was not found on TCP endpoint")
    kdc_host = tcp[0].normalize().URL
    if not kdc_host or kdc_host in ("0.0.0.0", "::", "::1", "localhost"):
        kdc_host = "127.0.0.1"

    udp = [
        p
        for p in publishers
        if (p.Protocol or "").lower() == "udp" and p.PublishedPort is not None
    ]
    udp_port = int(udp[0].PublishedPort) if udp and udp[0].PublishedPort else None

    host_krb5 = _write_host_krb5_conf(
        docker_env.workdir, kdc_host, int(kdc_port), udp_port=udp_port
    )
    os.environ["KRB5_CONFIG"] = str(host_krb5)
    os.environ["KRB5_CLIENT_KTNAME"] = str(
        docker_env.workdir / "keytabs" / "client.keytab"
    )

    ccache = docker_env.workdir / f"krb5cc-{os.getpid()}"
    ccache.unlink(missing_ok=True)
    kinit_env = dict(os.environ)
    kinit_env.pop("KRB5CCNAME", None)
    kinit_res = subprocess.run(
        [
            "kinit",
            "-c",
            str(ccache),
            "-k",
            "-t",
            os.environ["KRB5_CLIENT_KTNAME"],
            "sasluser@EXAMPLE.ORG",
        ],
        capture_output=True,
        text=True,
        env=kinit_env,
    )
    kinit_rc = kinit_res.returncode
    if kinit_rc != 0:
        err_detail = (
            getattr(kinit_res, "stderr", "") or getattr(kinit_res, "stdout", "") or ""
        ).strip()
        raise RuntimeError(
            "gssapi: host-side kinit failed; KDC unreachable from "
            f"client context (rc={kinit_rc}, err={err_detail!r}). See {host_krb5}."
        )
    os.environ["KRB5CCNAME"] = f"FILE:{ccache}"
