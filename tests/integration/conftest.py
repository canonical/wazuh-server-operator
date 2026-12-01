# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""General configuration module for integration tests."""

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING

import jubilant
import pytest
import pytest_jubilant

from tests.integration.helpers import (
    RsyslogCertificateAuthority,
    all_active_and_idle,
    all_units_active,
    configure_single_node,
    provision_rsyslog_certificates,
)

if TYPE_CHECKING:
    from opcli.pytest_plugin import CharmPathList

logger = logging.getLogger(__name__)

JUJU_WAIT_TIMEOUT = 10 * 60
DEPLOY_TIMEOUT = 30 * 60
MACHINE_CONTROLLER = "concierge-lxd"
MACHINE_MODEL_CONFIG = {
    "logging-config": "<root>=INFO;unit=DEBUG",
    "update-status-hook-interval": "5m",
}
WAZUH_SERVER_APP = "wazuh-server"
TRAEFIK_APP = "traefik-k8s"
MANUAL_TLS_APP = "manual-tls-certificates"
WAZUH_DASHBOARD_CHANNEL = "4.14/edge"
# renovate: depName="wazuh-dashboard"
WAZUH_DASHBOARD_REVISION = 28
WAZUH_INDEXER_CHANNEL = "4.14/edge"
# renovate: depName="wazuh-indexer"
WAZUH_INDEXER_REVISION = 18


def is_deployed(juju: jubilant.Juju, app: str) -> bool:
    """Check whether an application is already deployed in the model.

    Args:
        juju: the Jubilant instance.
        app: the application name.

    Returns:
        True if the application is present, for instance when reusing a kept model.
    """
    if app in juju.status().apps:
        logger.warning("Using existing application: %s", app)
        return True
    return False


@pytest.fixture(scope="module", autouse=True)
def _set_juju_timeout(juju: jubilant.Juju) -> None:
    """Set a longer wait timeout on the default model."""
    juju.wait_timeout = JUJU_WAIT_TIMEOUT


@pytest.fixture(scope="module", name="machine_juju")
def machine_juju_fixture(juju_factory: pytest_jubilant.JujuFactory) -> jubilant.Juju:
    """The machine (LXD) model hosting the OpenSearch charms."""
    machine_juju = juju_factory.get_juju("machine", controller=MACHINE_CONTROLLER)
    machine_juju.wait_timeout = JUJU_WAIT_TIMEOUT
    machine_juju.model_config(MACHINE_MODEL_CONFIG)
    return machine_juju


@pytest.fixture(scope="module", name="traefik")
def traefik_fixture(juju: jubilant.Juju) -> str:
    """Deploy the traefik charm."""
    if not is_deployed(juju, TRAEFIK_APP):
        juju.deploy(
            TRAEFIK_APP,
            app=TRAEFIK_APP,
            channel="latest/edge",
            revision=233,
            base="ubuntu@20.04",
            trust=True,
            config={"external_hostname": "wazuh-server.local"},
        )
    juju.wait(
        lambda status: jubilant.all_active(status, TRAEFIK_APP),
        error=lambda status: jubilant.any_error(status, TRAEFIK_APP),
        timeout=JUJU_WAIT_TIMEOUT,
    )
    return TRAEFIK_APP


@pytest.fixture(scope="module", name="manual_tls_certificates")
def manual_tls_certificates_fixture(juju: jubilant.Juju) -> str:
    """Deploy manual-tls-certificates: the test supplies the cert chain via juju actions."""
    if not is_deployed(juju, MANUAL_TLS_APP):
        juju.deploy(MANUAL_TLS_APP, app=MANUAL_TLS_APP, channel="1/stable")
        juju.wait(
            lambda status: jubilant.all_active(status, MANUAL_TLS_APP),
            error=lambda status: jubilant.any_error(status, MANUAL_TLS_APP),
        )
    return MANUAL_TLS_APP


@pytest.fixture(scope="module", name="machine_self_signed_certificates")
def machine_self_signed_certificates_fixture(machine_juju: jubilant.Juju) -> str:
    """Deploy the self-signed certificates charm."""
    app_name = "self-signed-certificates"
    if not is_deployed(machine_juju, app_name):
        machine_juju.deploy(
            app_name,
            app=app_name,
            channel="1/stable",
            config={"ca-common-name": "machine test CA"},
        )
    return app_name


@pytest.fixture(scope="module", name="rsyslog_ca")
def rsyslog_ca_fixture() -> RsyslogCertificateAuthority:
    """A runtime root+intermediate CA; its signed leaf forms a 3-element chain."""
    return RsyslogCertificateAuthority()


@pytest.fixture(scope="module", name="opensearch_provider")
def opensearch_provider_fixture(
    machine_juju: jubilant.Juju,
    pytestconfig: pytest.Config,
    machine_self_signed_certificates: str,
) -> str:
    """Deploy the opensearch charm."""
    app_name = "wazuh-indexer"
    if is_deployed(machine_juju, app_name):
        return app_name
    num_units = 1 if pytestconfig.getoption("--single-node-indexer") else 3
    machine_juju.deploy(
        app_name,
        app=app_name,
        channel=WAZUH_INDEXER_CHANNEL,
        revision=WAZUH_INDEXER_REVISION,
        base="ubuntu@22.04",
        num_units=num_units,
        config={"profile": "testing"},
    )
    machine_juju.integrate(machine_self_signed_certificates, app_name)
    machine_juju.wait(
        lambda status: jubilant.all_active(status, app_name),
        error=lambda status: jubilant.any_error(status, app_name),
        timeout=DEPLOY_TIMEOUT,
    )
    if num_units == 1:
        assert machine_juju.model
        configure_single_node(machine_juju.model)
    machine_juju.offer(app_name, endpoint="opensearch-client", name=app_name)
    return app_name


@pytest.fixture(scope="module", name="wazuh_dashboard")
def wazuh_dashboard_fixture(
    machine_juju: jubilant.Juju,
    opensearch_provider: str,
    machine_self_signed_certificates: str,
) -> str:
    """Deploy the wazuh dashboard charm."""
    app_name = "wazuh-dashboard"
    if is_deployed(machine_juju, app_name):
        return app_name
    machine_juju.deploy(
        app_name,
        app=app_name,
        channel=WAZUH_DASHBOARD_CHANNEL,
        revision=WAZUH_DASHBOARD_REVISION,
        base="ubuntu@22.04",
        num_units=1,
    )
    machine_juju.integrate(machine_self_signed_certificates, app_name)
    machine_juju.integrate(opensearch_provider, app_name)
    return app_name


@pytest.fixture(scope="session", name="charm")
def charm_fixture(charm_paths: "dict[str, CharmPathList]") -> str:
    """The packed wazuh-server charm."""
    return str(charm_paths[WAZUH_SERVER_APP].path)


# pylint: disable=too-many-arguments, too-many-positional-arguments
@pytest.fixture(scope="module", name="application")
def application_fixture(
    juju: jubilant.Juju,
    machine_juju: jubilant.Juju,
    charm: str,
    resource_images: dict[str, str],
    manual_tls_certificates: str,
    rsyslog_ca: RsyslogCertificateAuthority,
    opensearch_provider: str,
    traefik: str,
) -> str:
    """Deploy the charm."""
    if is_deployed(juju, WAZUH_SERVER_APP):
        return WAZUH_SERVER_APP

    juju.deploy(
        Path(charm),
        app=WAZUH_SERVER_APP,
        config={
            "logs-ca-cert": (Path(__file__).parent / "certs/ca.crt").read_text(),
            "enable-vulnerability-detection": False,
        },
        resources=resource_images,
        trust=True,
    )
    machine_model = (machine_juju.model or "").split(":")[-1]
    juju.integrate(
        WAZUH_SERVER_APP,
        f"{MACHINE_CONTROLLER}:admin/{machine_model}.{opensearch_provider}",
    )
    juju.integrate(manual_tls_certificates, WAZUH_SERVER_APP)
    juju.integrate(traefik, WAZUH_SERVER_APP)
    # manual-tls-certificates does not auto-issue: sign the rsyslog CSR and provide a 3-element
    # chain before waiting for active, otherwise the charm blocks waiting for its certificate.
    provision_rsyslog_certificates(juju, rsyslog_ca)
    juju.wait(
        lambda status: all_active_and_idle(status, traefik, WAZUH_SERVER_APP),
        error=lambda status: jubilant.any_error(status, traefik, WAZUH_SERVER_APP),
        delay=5,
        timeout=DEPLOY_TIMEOUT,
    )
    machine_juju.wait(
        lambda status: all_units_active(status, opensearch_provider),
        error=lambda status: jubilant.any_error(status, opensearch_provider),
        timeout=DEPLOY_TIMEOUT,
    )
    return WAZUH_SERVER_APP


@pytest.fixture(scope="module", name="any_opencti")
def opencti_any_charm_fixture(juju: jubilant.Juju, application: str) -> str:
    """Deploy OpenCTI any-charm and integrate with Wazuh Server."""
    app_name = "any-opencti"
    if not is_deployed(juju, app_name):
        any_charm_script = Path("tests/integration/any_charm.py").read_text(encoding="utf-8")
        juju.deploy(
            "any-charm",
            app=app_name,
            channel="beta",
            config={
                "src-overwrite": json.dumps({"any_charm.py": any_charm_script}),
                "python-packages": "PyJWT",
            },
        )
        juju.wait(
            lambda status: jubilant.all_agents_idle(status, app_name),
            error=lambda status: jubilant.any_error(status, app_name),
            timeout=JUJU_WAIT_TIMEOUT,
        )

    relations = juju.status().apps[application].relations
    interfaces = {rel.interface for rels in relations.values() for rel in rels}
    if "opencti_connector" not in interfaces:
        juju.integrate(app_name, f"{application}:opencti-connector")

    juju.wait(jubilant.all_active, error=jubilant.any_error, timeout=JUJU_WAIT_TIMEOUT)
    return app_name
