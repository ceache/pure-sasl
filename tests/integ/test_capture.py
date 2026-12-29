"""Integration self-check tests for the ``capture`` feature axis.

Modeled on ``kazoo/tests/integ/test_capture.py`` from python-zk/kazoo#802.
These tests run only when ``--sasl-features=capture`` is active and are
skipped otherwise by the ``sasl_features`` marker machinery.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import time

import pytest

from tests.integ.common import (
    SASLFeature,
    _assemble_tls_keylog,
    _evaluate_axis_markers,
)

_PCAPNG_MAGIC = (b"\x0a\x0d\x0d\x0a", b"\x4d\x3c\xb2\xa1")
_CAPTURE_OVERLAY = "docker-compose.features-capture.yml"
_MEMBERS = ("gsasl",)


@pytest.mark.sasl_features(require=["capture"])
def test_capture_feature_active(docker_compose_config):
    """A capture-enabled run must not be skipped and must layer the overlay."""
    assert _CAPTURE_OVERLAY in docker_compose_config["compose_files"]


@pytest.mark.sasl_features(require=["capture"])
def test_artifact_exists_and_valid(docker_compose, gsasl_server):
    """The gsasl-capture sidecar artifact exists and is a valid pcapng."""
    client = gsasl_server.get_client(
        mechanism="PLAIN",
        username="sasluser",
        password="saslpass",
    )
    with gsasl_server.connect() as session:
        session.authenticate(client)
        assert client.complete is True

    magics = {
        member: _wait_for_container_pcapng_magic(docker_compose, member)
        for member in _MEMBERS
    }
    _assert_container_frames_present(docker_compose)

    artifacts = list(
        Path(os.environ["PURESASL_TESTING_WORK_DIR"]).glob(
            "captures/puresasl-client-*.pcapng"
        )
    )
    _probe_host_artifacts(artifacts, magics)


@pytest.mark.sasl_auth("tls", "gssapi")
@pytest.mark.sasl_features(require=["capture"])
def test_tls_keylog_emitted(docker_env, gsasl_server):
    """A tls/gssapi + capture run emits the TLS decryption material."""
    client = gsasl_server.get_client(
        mechanism="PLAIN",
        username="sasluser",
        password="saslpass",
    )
    with gsasl_server.connect(use_tls=True) as session:
        session.authenticate(client)
        assert client.complete is True

    _wait_for_host_keylog(docker_env.workdir)

    emitted = _assemble_tls_keylog(
        docker_env.workdir, docker_env.auth, docker_env.features
    )
    assert emitted is not None, "no keylog material assembled on tls+capture"
    paths = {p.name for p in emitted}
    assert "gsasl-secrets.log" in paths
    assert "server-cert.pem" in paths
    assert "ca.pem" in paths

    keylog = docker_env.workdir / "captures" / "tls" / "gsasl-secrets.log"
    assert keylog.stat().st_size > 0, "keylog is empty after a TLS handshake"
    for name in ("server-cert.pem", "ca.pem"):
        material = (docker_env.workdir / "captures" / "tls" / name).read_text()
        assert material.startswith("-----BEGIN CERTIFICATE-----"), (
            f"{name} is not a PEM certificate"
        )


@pytest.mark.sasl_auth("plain")
@pytest.mark.sasl_features(require=["capture"])
def test_non_tls_emits_no_keylog(docker_env):
    """Non-tls capture runs must not emit TLS decryption material."""
    tls_dir = docker_env.workdir / "captures" / "tls"
    assert not tls_dir.exists(), (
        f"decryption material {tls_dir} emitted on non-tls axis "
        f"(auth={docker_env.auth.value})"
    )


@pytest.mark.sasl_features(require=["capture"])
def test_capture_outcomes_identical(request, docker_env):
    """Adding the ``capture`` feature must not alter any test's outcome."""
    items = list(request.session.items)
    assert items, "no collected items to parity-check"
    active_features = docker_env.features
    assert SASLFeature.CAPTURE in active_features
    baseline_features = tuple(
        f for f in active_features if f is not SASLFeature.CAPTURE
    )

    for item in items:
        marker = item.get_closest_marker("sasl_features")
        require = (marker.kwargs or {}).get("require") or () if marker else ()
        if "capture" in require:
            continue
        with_capture = _evaluate_axis_markers(item, docker_env.auth, active_features)
        without_capture = _evaluate_axis_markers(
            item, docker_env.auth, baseline_features
        )
        assert without_capture == with_capture, (
            f"capture changed the outcome of {item.nodeid}: "
            f"without={without_capture!r} with={with_capture!r}"
        )


def _container_exec(
    docker_compose, member: str, command: list[str]
) -> tuple[str, str, int]:
    """Run a command inside the ``{member}-capture`` sidecar container."""
    stdout, stderr, exit_code = docker_compose.exec_in_container(
        command, service_name=f"{member}-capture"
    )
    return stdout, stderr, exit_code


def _member_pcapngs(member: str) -> str:
    return f"/captures/puresasl-client-{member}-*.pcapng"


def _newest_member_pcapng(docker_compose, member: str) -> str:
    stdout, _stderr, exit_code = _container_exec(
        docker_compose,
        member,
        ["sh", "-c", f"ls -t {_member_pcapngs(member)} 2>/dev/null | head -1"],
    )
    if exit_code != 0 or not stdout.strip():
        raise AssertionError(
            f"no capture file for {member} "
            f"(service {member}-capture, glob {_member_pcapngs(member)})"
        )
    return stdout.strip().splitlines()[0]


def _wait_for_container_pcapng_magic(docker_compose, member: str) -> bytes:
    last_magic = b""
    last_error: Exception | None = None
    for _ in range(50):
        try:
            newest = _newest_member_pcapng(docker_compose, member)
            stdout, _stderr, exit_code = _container_exec(
                docker_compose,
                member,
                ["sh", "-c", f"head -c 4 {newest}"],
            )
            if exit_code == 0:
                last_magic = stdout.encode("latin-1")
            if last_magic:
                break
        except (RuntimeError, OSError) as exc:
            last_error = exc
        time.sleep(0.2)
    if not last_magic:
        raise AssertionError(
            f"capture sidecar {member}-capture pcapng missing or unreadable"
            + (f" ({last_error})" if last_error else "")
        )
    assert last_magic in _PCAPNG_MAGIC, (
        f"{member}: not a pcapng header ({last_magic!r})"
    )
    return last_magic


def _assert_container_frames_present(docker_compose) -> None:
    ports: set[int] = set()
    for _ in range(50):
        for member in _MEMBERS:
            try:
                newest = _newest_member_pcapng(docker_compose, member)
            except AssertionError:
                continue
            stdout, _stderr, exit_code = _container_exec(
                docker_compose,
                member,
                [
                    "tshark",
                    "-r",
                    newest,
                    "-T",
                    "fields",
                    "-e",
                    "tcp.port",
                ],
            )
            if exit_code == 0 and stdout.strip():
                tokens = [tok for line in stdout.split() for tok in line.split(",")]
                ports |= {int(tok) for tok in tokens if tok.isdigit()}
        if ports & {2443, 2444}:
            break
        time.sleep(0.2)
    assert ports & {2443, 2444}, (
        f"no client-port frames captured across {_MEMBERS} (ports={sorted(ports)})"
    )


def _wait_for_host_keylog(workdir: Path) -> None:
    for _ in range(50):
        for node in _MEMBERS:
            keylog = workdir / "logs" / node / "tls-secrets.log"
            try:
                if keylog.stat().st_size > 0:
                    return
            except OSError:
                continue
        time.sleep(0.2)


def _probe_host_artifacts(artifacts: list[Path], magics: dict[str, bytes]) -> None:
    assert artifacts, "no host capture artifacts found under captures/"
    for artifact in artifacts:
        try:
            with artifact.open("rb") as handle:
                head = handle.read(4)
        except OSError:
            continue
        assert head in _PCAPNG_MAGIC, (
            f"host artifact {artifact.name} out of sync with sidecar: {head!r}"
        )
    _run_capinfos_if_available(artifacts)


def _run_capinfos_if_available(artifacts: list[Path]) -> None:
    capinfos = shutil.which("capinfos")
    if capinfos is None:
        return
    for artifact in artifacts:
        result = subprocess.run(
            [capinfos, str(artifact)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, (
            f"capinfos failed on {artifact}:\n{result.stdout}\n{result.stderr}"
        )
