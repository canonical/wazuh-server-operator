#!/usr/bin/env python3

# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration tests."""

import json
import logging
import secrets
import ssl
import time
from pathlib import Path

import jubilant
import pytest
import requests
import requests.adapters
import sh
import yaml
from tenacity import RetryError

import state
import wazuh
from tests.integration.helpers import (
    RsyslogCertificateAuthority,
    all_active_and_idle,
    all_units_active,
    append_wazuh_alert,
    authenticate_wazuh_api,
    count_indexed_events,
    filebeat_diagnostics,
    found_in_logs,
    get_api_credentials,
    get_api_credentials_revision,
    get_k8s_service_address,
    get_leader,
    get_unit_ip,
    get_units,
    get_wazuh_ip,
    model_name,
    provision_rsyslog_certificates,
    refresh_wazuh_indices,
    send_syslog_over_tls,
    wait_for_indexed_event,
)

logger = logging.getLogger(__name__)
WAIT_TIMEOUT = 1400
ACTION_TIMEOUT = 600
FILEBEAT_FLUSH_DELAY = 10
POD_REPLACEMENT_TIMEOUT = 300
RELATION_DATA_TIMEOUT = 180

CHARMCRAFT = yaml.safe_load(Path("./charmcraft.yaml").read_text(encoding="utf-8"))
APP_NAME = CHARMCRAFT["name"]

PEBBLE_SOCKET = "/charm/containers/wazuh-server/pebble.socket"
PEBBLE = f"PEBBLE_SOCKET={PEBBLE_SOCKET} /charm/bin/pebble"
PEBBLE_EXEC = f"PEBBLE_SOCKET={PEBBLE_SOCKET} /charm/bin/pebble exec"


def wait_all_active(juju: jubilant.Juju, *apps: str) -> None:
    """Wait for the applications to be active and idle."""
    juju.wait(
        lambda status: all_active_and_idle(status, *apps),
        error=lambda status: jubilant.any_error(status, *apps),
        delay=5,
        timeout=WAIT_TIMEOUT,
    )


def get_pod_uid(pod_name: str, namespace: str) -> str | None:
    """Get the UID of a pod, or None if the pod does not exist."""
    try:
        return str(
            sh.kubectl.get.pod(pod_name, "-o", "jsonpath={.metadata.uid}", namespace=namespace)
        ).strip()
    except sh.ErrorReturnCode:
        return None


def delete_pod_and_wait(juju: jubilant.Juju, unit: str, application: str) -> None:
    """Delete the pod of a unit and wait for the replacement to be ready and active.

    The StatefulSet controller recreates the pod asynchronously, so wait for a pod with a new
    UID to exist before waiting for it to be ready: `kubectl wait` fails with NotFound if the
    replacement has not been created yet, and would succeed on the pod being deleted.
    """
    namespace = model_name(juju)
    pod_name = unit.replace("/", "-")
    old_uid = get_pod_uid(pod_name, namespace)
    sh.kubectl.delete.pod(pod_name, namespace=namespace)
    deadline = time.monotonic() + POD_REPLACEMENT_TIMEOUT
    while get_pod_uid(pod_name, namespace) in (None, old_uid):
        assert time.monotonic() < deadline, f"Pod {pod_name} was not replaced"
        time.sleep(1)
    sh.kubectl.wait(
        f"pod/{pod_name}",
        "--for=condition=Ready",
        namespace=namespace,
        timeout="10m",
    )
    wait_all_active(juju, application)


def test_api(juju: jubilant.Juju, application: str, traefik: str):
    """
    Arrange: deploy the charm together with related charms.
    Act: do nothing.
    Assert: the default credentials are no longer valid for the API.
    """
    wait_all_active(juju, application, traefik)

    traefik_ip = get_k8s_service_address(juju, "traefik-k8s-lb")
    response = requests.get(  # nosec
        f"https://{traefik_ip}:{wazuh.API_PORT}/security/user/authenticate",
        auth=("wazuh", state.WAZUH_USERS["wazuh"]["default_password"]),
        timeout=10,
        verify=False,
    )

    assert response.status_code == 401, response.content


def test_clustering_ok(juju: jubilant.Juju, application: str, traefik: str):
    """
    Arrange: deploy the charm together with related charms.
    Act: scale up to two units.
    Assert: the clustering config is valid.
    """
    missing_units = 2 - len(get_units(juju, application))
    if missing_units > 0:
        juju.add_unit(application, num_units=missing_units)
    wait_all_active(juju, application, traefik)
    wazuh_unit = get_units(juju, application)[0]
    task = juju.exec(
        f"{PEBBLE_EXEC} -- /var/ossec/bin/cluster_control -l", unit=wazuh_unit, wait=10
    )
    assert "master" in task.stdout, task.stdout
    assert "worker" in task.stdout, task.stdout

    task = juju.exec(
        f"{PEBBLE_EXEC} -- /var/ossec/bin/cluster_control -i", unit=wazuh_unit, wait=10
    )
    assert "connected nodes (1)" in task.stdout, task.stdout
    assert "wazuh-server-1" in task.stdout, task.stdout


def test_cluster_api_credentials(juju: jubilant.Juju, application: str, traefik: str):
    """
    Arrange: NA, leverage prior test's arrangement.
    Act: retrieve leader-created API credentials, test against leader and non-leader API.
    Assert: the API credentials are valid.
    """
    wait_all_active(juju, application, traefik)

    wazuh_leader = get_leader(juju, application)
    credentials = get_api_credentials(juju, wazuh_leader)
    password = credentials["wazuh"]

    for unit in get_units(juju, application):
        ip = get_unit_ip(juju, unit)
        logger.info("Attempting auth with Wazuh API on unit %s (IP %s)", unit, ip)
        response = authenticate_wazuh_api(ip, "wazuh", password)
        assert response.status_code == 200, f"Wazuh API authentication failed for {unit}."
        logger.info("Successfully authenticated to API on unit %s", unit)


def test_rsyslog_invalid_server_ca(juju: jubilant.Juju, application: str):
    """
    Arrange: a working Wazuh deployment with a CA not matching the client CA
    Act: send a syslog message over tls
    Assert: the client raises an error
    """
    assert application
    ca_cert = (Path(__file__).parent / "certs/ca.crt").read_text()
    wazuh_ip = get_wazuh_ip(juju)

    with pytest.raises(ssl.SSLCertVerificationError):
        send_syslog_over_tls("test", host=wazuh_ip, server_ca=ca_cert, valid_cn=True)


@pytest.mark.parametrize(
    ["valid_cn", "expect_logs"],
    [
        pytest.param(True, True, id="valid"),
        pytest.param(False, False, id="invalid"),
    ],
)
def test_rsyslog_client_cn(
    juju: jubilant.Juju,
    application: str,
    traefik: str,
    rsyslog_ca: RsyslogCertificateAuthority,
    valid_cn: bool,
    expect_logs: bool,
):
    """
    Arrange: a working Wazuh deployment with a log-certification-authority configured
    Act: send a syslog message over tls (with or without a valid CN)
    Assert: the message appears in the log only if the CN is valid
    """
    missing_units = 2 - len(get_units(juju, application))
    if missing_units > 0:
        juju.add_unit(application, num_units=missing_units)
        # The new unit requests its own rsyslog certificate; provide it before waiting active.
        provision_rsyslog_certificates(juju, rsyslog_ca)
        wait_all_active(juju, application, traefik)
    server_ca_cert = rsyslog_ca.root_certificate
    wazuh_ip = get_wazuh_ip(juju)

    needle = secrets.token_hex()
    sent = send_syslog_over_tls(needle, host=wazuh_ip, server_ca=server_ca_cert, valid_cn=valid_cn)
    assert sent, "Log was not sent."

    sent = send_syslog_over_tls(needle, host=wazuh_ip, server_ca=server_ca_cert, valid_cn=valid_cn)
    assert sent, "Log was not sent."
    log_timeout = 15.0 if expect_logs else 0.0
    units = get_units(juju, application)
    found_0 = found_in_logs(juju, needle, units[0], timeout=log_timeout)
    found_1 = found_in_logs(juju, needle, units[1], timeout=log_timeout)

    found = found_0 or found_1
    assert found is expect_logs, f"Found logs={found}, while expected logs={expect_logs}"


def _relation_application_data(
    juju: jubilant.Juju, unit: str, endpoint: str, remote_app: str, keys: list[str]
) -> dict:
    """Return the data published by the remote application on a relation, once it holds the keys.

    The data is read with the `relation-get` hook tool and polled, as the charms publish it
    asynchronously. `juju show-unit` is not used as it reports the application data from the
    opposite side of the relation in Juju 4 compared to Juju 3.
    """
    deadline = time.monotonic() + RELATION_DATA_TIMEOUT
    while True:
        app_data: dict = {}
        relation_ids = juju.exec(f"relation-ids {endpoint}", unit=unit).stdout.split()
        for relation_id in relation_ids:
            task = juju.exec(
                f"relation-get --app -r {relation_id} - {remote_app} --format json", unit=unit
            )
            app_data = json.loads(task.stdout or "{}")
        if all(key in app_data for key in keys) or time.monotonic() >= deadline:
            return app_data
        time.sleep(5)


def test_opencti_integration(juju: jubilant.Juju, any_opencti: str, application: str):
    """
    Arrange: A working Wazuh deployment integrated with OpenCTI any-charm.
    Act: Get the unit data for both wazuh-server and any-opencti charms.
    Assert: The required opencti data is present.
    """
    assert any_opencti
    assert application

    any_opencti_unit = get_units(juju, any_opencti)[0]
    keys = ["connector_charm_name", "connector_type"]
    app_data = _relation_application_data(
        juju, any_opencti_unit, "require-opencti-connector", application, keys
    )
    for key in keys:
        assert key in app_data, f"Missing key in app data: {key}"

    wazuh_server_unit = get_units(juju, application)[0]
    keys = ["opencti_url", "opencti_token"]
    app_data = _relation_application_data(
        juju, wazuh_server_unit, "opencti-connector", any_opencti, keys
    )
    for key in keys:
        assert key in app_data, f"Missing key in app data: {key}"


def test_filebeat_credentials(
    juju: jubilant.Juju,
    machine_juju: jubilant.Juju,
    application: str,
    opensearch_provider: str,
):
    """
    Arrange: A working Wazuh deployment integrated with the Wazuh indexer.
    Act: Validate filebeat output configuration.
    Assert: Filebeat successfully authenticates to and trusts the indexer.
    """
    assert application

    wait_all_active(juju, application)
    machine_juju.wait(
        lambda status: all_units_active(status, opensearch_provider),
        error=lambda status: jubilant.any_error(status, opensearch_provider),
        timeout=WAIT_TIMEOUT,
    )
    wazuh_unit = get_units(juju, application)[0]
    task = juju.exec(f"{PEBBLE_EXEC} -- /usr/bin/filebeat test output", unit=wazuh_unit, wait=10)
    logger.info("filebeat output test: %s", task.stdout)


def test_filebeat_does_not_replay_events_across_pod_restart(
    juju: jubilant.Juju,
    machine_juju: jubilant.Juju,
    application: str,
    opensearch_provider: str,
):
    """
    Arrange: append a unique alert and wait for Indexer to contain one document.
    Act: delete the Kubernetes pod and wait for the replacement to become ready.
    Assert: new events are ingested and the original event is not indexed again.
    """
    unit = get_units(juju, application)[0]
    indexer_unit = get_units(machine_juju, opensearch_provider)[0]
    password_task = machine_juju.run(
        indexer_unit, "get-password", {"username": "admin"}, wait=ACTION_TIMEOUT
    )
    indexer_password = password_task.results.get("password")
    assert indexer_password, password_task.results

    indexer_address = (
        machine_juju.status().apps[opensearch_provider].units[indexer_unit].public_address
    )
    assert indexer_address
    indexer_host = f"[{indexer_address}]" if ":" in indexer_address else indexer_address
    indexer_endpoint = f"https://{indexer_host}:9200"

    logger.info("Filebeat checkpoint 1: output and service are ready before ingestion")
    task = juju.exec(f"{PEBBLE} services filebeat", unit=unit, wait=10)
    assert "active" in task.stdout, task.stdout

    original_event = secrets.token_hex()
    assert count_indexed_events(indexer_endpoint, indexer_password, original_event) == 0
    append_wazuh_alert(juju, unit, original_event)
    logger.info("Filebeat checkpoint 2: original event is present in alerts.json")
    try:
        original_count = wait_for_indexed_event(indexer_endpoint, indexer_password, original_event)
    except RetryError:
        diagnostics = filebeat_diagnostics(juju, unit, original_event)
        pytest.fail(
            f"Filebeat checkpoint 3 failed: original event was not indexed\n{diagnostics}",
            pytrace=False,
        )
    assert original_count == 1
    logger.info("Filebeat checkpoint 3: original event is indexed exactly once")

    # Give Filebeat time to persist its registry, otherwise the event is replayed after the restart.
    time.sleep(FILEBEAT_FLUSH_DELAY)
    delete_pod_and_wait(juju, unit, application)
    logger.info("Filebeat checkpoint 4: replacement pod is ready and workload is active")

    unit = get_units(juju, application)[0]
    task = juju.exec(f"{PEBBLE} services filebeat", unit=unit, wait=10)
    assert "filebeat" in task.stdout
    assert "active" in task.stdout

    resumed_event = secrets.token_hex()
    append_wazuh_alert(juju, unit, resumed_event)
    logger.info("Filebeat checkpoint 5: resumed event is present in alerts.json")
    try:
        resumed_count = wait_for_indexed_event(indexer_endpoint, indexer_password, resumed_event)
    except RetryError:
        diagnostics = filebeat_diagnostics(juju, unit, resumed_event)
        pytest.fail(
            f"Filebeat checkpoint 6 failed: resumed event was not indexed\n{diagnostics}",
            pytrace=False,
        )
    assert resumed_count == 1
    logger.info("Filebeat checkpoint 6: resumed event is indexed exactly once")
    refresh_wazuh_indices(indexer_endpoint, indexer_password)
    assert count_indexed_events(indexer_endpoint, indexer_password, original_event) == 1
    logger.info("Filebeat checkpoint 7: original event was not replayed")


def test_rsyslog_full_chain_written(juju: jubilant.Juju, application: str):
    """
    Arrange: a Wazuh deployment whose rsyslog certificate is issued from a 3-tier chain
        (leaf -> intermediate -> root).
    Act: read the certificate file the charm wrote for rsyslog.
    Assert: it holds the full chain (>= 3 certificates), not just the leaf.

    That the served chain actually validates against the root (i.e. the intermediate is
    presented) is covered by test_rsyslog_client_cn, which trusts only the root CA.
    """
    wazuh_unit = get_units(juju, application)[0]
    task = juju.exec(f"{PEBBLE_EXEC} -- cat /etc/rsyslog.d/certs/certificate.pem", unit=wazuh_unit)
    certificate_count = task.stdout.count("-----BEGIN CERTIFICATE-----")
    assert certificate_count >= 3, f"Expected the full chain, found {certificate_count}"


def test_api_credentials_survive_pod_restart(juju: jubilant.Juju, application: str):
    """
    Arrange: a deployed Wazuh with previously-rotated API credentials in the secret.
    Act: force-delete the pod and wait for the replacement to become ready.
    Assert: the credentials in the Juju secret are unchanged, the secret revision is
        unchanged, and the credentials still authenticate against the API.
    """
    leader = get_leader(juju, application)

    credentials_before = get_api_credentials(juju, leader)
    revision_before = get_api_credentials_revision(juju)
    assert credentials_before, "Expected API credentials secret to be present"

    delete_pod_and_wait(juju, leader, application)

    credentials_after = get_api_credentials(juju, leader)
    revision_after = get_api_credentials_revision(juju)
    assert credentials_after, "Expected API credentials secret to still be present"

    assert credentials_before == credentials_after, (
        f"API credentials were rotated across pod restart. "
        f"Before: {credentials_before}, after: {credentials_after}"
    )
    assert revision_before == revision_after, (
        f"API credentials secret revision changed across pod restart. "
        f"Before: {revision_before}, after: {revision_after}"
    )

    api_ip = get_unit_ip(juju, leader)
    for username, password in credentials_after.items():
        response = authenticate_wazuh_api(api_ip, username, password)
        assert response.status_code == 200, (
            f"API authentication failed for user {username} after pod restart: "
            f"status {response.status_code}"
        )
