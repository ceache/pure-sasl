from __future__ import annotations

from typing import TYPE_CHECKING

from tests.integ.fixtures import (
    docker_compose,
    docker_compose_config,
    docker_env,
    gsasl_server,
    gsasl_server_session,
    pytest_addoption as puresasl_fixtures_pytest_addoption,
    pytest_collection_modifyitems as puresasl_fixtures_pytest_collection_modifyitems,
    pytest_configure as puresasl_fixtures_pytest_configure,
    sasl_client,
)

__all__ = [
    "docker_compose",
    "docker_compose_config",
    "docker_env",
    "gsasl_server",
    "gsasl_server_session",
    "sasl_client",
]

if TYPE_CHECKING:
    import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    puresasl_fixtures_pytest_addoption(parser)


def pytest_configure(config: pytest.Config) -> None:
    puresasl_fixtures_pytest_configure(config)


def pytest_collection_modifyitems(
    session: pytest.Session, config: pytest.Config, items: list[pytest.Item]
) -> None:
    puresasl_fixtures_pytest_collection_modifyitems(session, config, items)
