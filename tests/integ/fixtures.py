"""Thin pytest glue for the pure-sasl integration test harness.

Modeled on ``kazoo.testing.fixtures`` from python-zk/kazoo#802. All business
logic lives in :mod:`tests.integ.common`.
"""

from __future__ import annotations

from importlib import resources
import os
import pathlib
from typing import TYPE_CHECKING
import uuid

import pytest

from tests.integ import common

if TYPE_CHECKING:
    from collections.abc import Iterator
    from typing import Any

    from testcontainers.compose import DockerCompose

    from puresasl.client import SASLClient

__all__ = [
    "docker_compose",
    "docker_compose_config",
    "docker_env",
    "gsasl_server",
    "gsasl_server_session",
    "sasl_client",
]


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register CLI options for the two testing axes."""
    parser.addoption(
        "--sasl-auth",
        action="store",
        default=None,
        choices=[mode.value for mode in common.SASLAuthMode],
        help=(
            "SASL authentication flavor: plain, tls, gssapi. "
            "Defaults to $PURESASL_TESTING_AUTH or $SASL_AUTH or 'plain'."
        ),
    )
    parser.addoption(
        "--sasl-features",
        action="store",
        default=None,
        help=(
            "Comma-separated feature set: standard, capture. "
            "Defaults to $PURESASL_TESTING_FEATURES or $SASL_FEATURES or "
            "'standard'."
        ),
    )


def pytest_configure(config: pytest.Config) -> None:
    """Register custom markers so pytest knows about them."""
    config.addinivalue_line(
        "markers",
        "sasl_auth(modes): Run only when the active SASL auth mode is one "
        "of the specified modes.",
    )
    config.addinivalue_line(
        "markers",
        "sasl_features(features): Run only when all specified features "
        "are active on the server stack.",
    )


def pytest_collection_modifyitems(
    session: pytest.Session,
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Apply collection-time skip evaluation for the axis markers."""
    auth, features = common._resolve_axis_options(config, export_env=False)
    for item in items:
        reason = common._evaluate_axis_markers(item, auth, features)
        if reason is not None:
            item.add_marker(pytest.mark.skip(reason=reason))


@pytest.fixture(scope="session", autouse=True)
def docker_env(
    pytestconfig: pytest.Config,
    tmp_path_factory: pytest.TempPathFactory,
) -> "Iterator[common.PureSaslEnv]":
    tmp_path: pathlib.Path = tmp_path_factory.getbasetemp()
    old_environ = dict(os.environ)
    try:
        os.environ["PURESASL_TESTING_WORK_DIR"] = common._daemon_mount_path(tmp_path)
        os.environ["COMPOSE_PROJECT_NAME"] = f"puresasl-{uuid.uuid4().hex[:8]}"
        auth, features = common._resolve_axis_options(pytestconfig)
        yield common.PureSaslEnv(
            workdir=tmp_path,
            auth=auth,
            features=features,
        )
    finally:
        os.environ.clear()
        os.environ.update(old_environ)


@pytest.fixture(scope="session")
def docker_compose_config(
    docker_env: "common.PureSaslEnv",
) -> dict[str, Any]:
    """Resolve the docker-compose overlay files for the active axis."""
    auth = docker_env.auth
    features = docker_env.features
    compose_files = common.resolve_compose_files(auth, features)
    return {
        "auth": auth,
        "features": features,
        "compose_files": compose_files,
    }


@pytest.fixture(scope="session")
def docker_compose(
    request: pytest.FixtureRequest,
    docker_compose_config: dict[str, Any],
    docker_env: "common.PureSaslEnv",
) -> "Iterator[DockerCompose]":
    """Start the GNU SASL server stack via docker-compose (testcontainers)."""
    from testcontainers.compose import DockerCompose

    with resources.as_file(resources.files("tests.integ")) as context_path:
        context = str(context_path)
        os.environ["PURESASL_TESTING_COMPOSE_DIR"] = common._daemon_mount_path(
            context_path
        )
        common._ensure_docker_available(context)

        compose = DockerCompose(
            context=context,
            compose_file_name=docker_compose_config["compose_files"],
            build=True,
        )

        if common.SASLFeature.CAPTURE in docker_compose_config["features"]:
            # Pre-create captures/ world-writable so Alpine's dumpcap (with
            # file caps stripping CAP_DAC_OVERRIDE) and the host test process
            # can both write under pytest's 0700 tmp_path.
            captures_dir = docker_env.workdir / "captures"
            captures_dir.mkdir(parents=True, exist_ok=True)
            captures_dir.chmod(0o777)
            common._build_capture_images(compose, context)

        started = False
        try:
            common.set_compose_handle(compose)
            compose.start()
            for node in ("gsasl-service",):
                container = compose.get_container(node)
                if container.Health != "healthy":
                    raise RuntimeError(
                        f"{node} did not become healthy after `docker compose "
                        f"up --wait` (state={container.State!r}, "
                        f"health={container.Health!r})"
                    )
            started = True
            yield compose
        finally:
            try:
                if not started or request.session.testsfailed:
                    common.dump_server_logs(compose)
                emitted = common._assemble_tls_keylog(
                    docker_env.workdir, docker_env.auth, docker_env.features
                )
                if emitted:
                    paths = ", ".join(map(str, emitted))
                    print(f"[puresasl] capture keylog artifacts: {paths}")
            finally:
                common.set_compose_handle(None)
                compose.stop()


@pytest.fixture(scope="session")
def gsasl_server_session(
    docker_compose: "DockerCompose",
    docker_env: "common.PureSaslEnv",
) -> "common._GsaslEndpoints":
    """Resolve immutable host/ports and Kerberos client env once per session."""
    endpoints = common._resolve_gsasl_endpoints(docker_compose, docker_env.auth)
    if docker_env.auth is common.SASLAuthMode.GSSAPI:
        common._export_krb5_client_env(docker_env, docker_compose)
    return endpoints


@pytest.fixture(scope="function")
def gsasl_server(
    docker_compose: "DockerCompose",
    docker_env: "common.PureSaslEnv",
    gsasl_server_session: "common._GsaslEndpoints",
) -> "common.GsaslServer":
    """Provide a per-test handle on the running GNU SASL server."""
    return common.GsaslServer(
        host=gsasl_server_session.host,
        plain_port=gsasl_server_session.plain_port,
        tls_port=gsasl_server_session.tls_port,
        compose=docker_compose,
        workdir=docker_env.workdir,
        auth=docker_env.auth,
        features=docker_env.features,
    )


@pytest.fixture(scope="function")
def sasl_client(
    gsasl_server: "common.GsaslServer",
) -> "Iterator[SASLClient]":
    """Create a default SASLClient instance targeting the running server."""
    client = gsasl_server.get_client()
    yield client
    if getattr(client, "_chosen_mech", None) is not None:
        client.dispose()
