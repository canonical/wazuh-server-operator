# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration test helpers."""

import base64
import datetime
import json
import logging
import socket
import ssl
import time
from pathlib import Path

import jubilant
import requests
import sh
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from tenacity import (
    RetryCallState,
    retry,
    retry_if_exception_type,
    retry_if_result,
    stop_after_delay,
    wait_exponential,
    wait_fixed,
)

import state
import wazuh

logger = logging.getLogger(__name__)

PEBBLE_EXEC = "PEBBLE_SOCKET=/charm/containers/wazuh-server/pebble.socket /charm/bin/pebble exec"


def model_name(juju: jubilant.Juju) -> str:
    """Return the model name of a Jubilant instance without its controller prefix.

    Args:
        juju: the Jubilant instance.

    Returns:
        the bare model name, which is also the Kubernetes namespace for k8s models.
    """
    assert juju.model
    return juju.model.split(":")[-1]


def all_active_and_idle(status: jubilant.Status, *apps: str) -> bool:
    """Return whether the applications are active with no hooks running.

    Args:
        status: the Juju status.
        apps: the applications to check.

    Returns:
        True if all units of the applications are active and their agents idle.
    """
    return jubilant.all_active(status, *apps) and jubilant.all_agents_idle(status, *apps)


def all_units_active(status: jubilant.Status, *apps: str) -> bool:
    """Return whether every unit of the applications is active, ignoring the application status.

    The single-node wazuh-indexer reports a blocked application status because of unassigned
    replica shards, while its unit stays active.

    Args:
        status: the Juju status.
        apps: the applications to check.

    Returns:
        True if all applications have units and all of them are active.
    """
    return all(
        app in status.apps
        and status.apps[app].units
        and all(unit.is_active for unit in status.apps[app].units.values())
        for app in apps
    )


def get_units(juju: jubilant.Juju, app: str) -> list[str]:
    """Return the sorted unit names of an application.

    Args:
        juju: the Jubilant instance.
        app: the application name.

    Returns:
        the unit names, ordered by unit number.
    """
    units = juju.status().apps[app].units
    return sorted(units, key=lambda name: int(name.rsplit("/", 1)[1]))


def get_leader(juju: jubilant.Juju, app: str) -> str:
    """Return the leader unit of an application.

    Args:
        juju: the Jubilant instance.
        app: the application name.

    Returns:
        the name of the leader unit.

    Raises:
        AssertionError: if no leader unit can be found.
    """
    for name, unit in juju.status().apps[app].units.items():
        if unit.leader:
            return name
    raise AssertionError(f"Could not find leader unit for application {app}")


def get_api_credentials(juju: jubilant.Juju, unit: str) -> dict[str, str]:
    """Fetch the Wazuh API credentials from the Juju secret on a unit.

    Args:
        juju: the Jubilant instance.
        unit: the unit to run the secret-get command on.

    Returns:
        a map of username to password for each user in the secret.

    Raises:
        AssertionError: if any user's credential cannot be read from the secret.
    """
    try:
        task = juju.exec(
            f"secret-get --refresh --label {state.WAZUH_API_CREDENTIAL_SECRET_LABEL} "
            "--format json",
            unit=unit,
            wait=10,
        )
    except jubilant.TaskError as exc:
        raise AssertionError(
            f"Failed to read the API credentials secret: {exc.task.stderr or exc.task.stdout}"
        ) from exc
    # Parse JSON: the YAML output quotes passwords starting with special characters.
    content = json.loads(task.stdout)
    missing = [username for username in state.WAZUH_USERS if not content.get(username)]
    if missing:
        raise AssertionError(f"Credentials missing from the secret for users: {missing}")
    return {username: content[username] for username in state.WAZUH_USERS}


def get_api_credentials_revision(juju: jubilant.Juju) -> int:
    """Return the latest revision of the Wazuh API credentials secret.

    Args:
        juju: the Jubilant instance.

    Returns:
        the latest revision number of the secret.

    Raises:
        AssertionError: if the secret is not found.
    """
    for secret in juju.secrets():
        if secret.label == state.WAZUH_API_CREDENTIAL_SECRET_LABEL:
            return secret.revision
    raise AssertionError(f"Secret with label {state.WAZUH_API_CREDENTIAL_SECRET_LABEL} not found")


API_AUTH_TIMEOUT = 180


def _raise_api_auth_failure(retry_state: RetryCallState) -> requests.Response:
    """Raise an assertion error describing why the API authentication never succeeded.

    Args:
        retry_state: the tenacity state of the exhausted retries.

    Raises:
        AssertionError: always, with the last status code or exception.
    """
    outcome = retry_state.outcome
    if outcome is None or outcome.failed:
        last = f"exception {outcome.exception()!r}" if outcome else "no attempt"
    else:
        last = f"status {outcome.result().status_code}"
    raise AssertionError(
        f"Wazuh API authentication did not succeed after {retry_state.attempt_number} "
        f"attempts ({API_AUTH_TIMEOUT}s); last result: {last}"
    )


@retry(
    retry=(
        retry_if_exception_type(requests.exceptions.RequestException)
        | retry_if_result(lambda response: response.status_code != 200)
    ),
    stop=stop_after_delay(API_AUTH_TIMEOUT),
    wait=wait_exponential(multiplier=1, min=1, max=10),
    retry_error_callback=_raise_api_auth_failure,
)
def authenticate_wazuh_api(api_ip: str, username: str, password: str) -> requests.Response:
    """Authenticate against the Wazuh API, retrying until it succeeds or times out.

    The API can refuse connections or reject requests while Wazuh restarts, so both
    connection errors and non-200 responses are retried.

    Args:
        api_ip: the IP address of the Wazuh API.
        username: the username to authenticate as.
        password: the password to authenticate with.

    Returns:
        the HTTP response.
    """
    return requests.get(  # nosec
        f"https://{api_ip}:{wazuh.API_PORT}/security/user/authenticate",
        auth=(username, password),
        timeout=10,
        verify=False,
    )


def get_unit_ip(juju: jubilant.Juju, unit: str) -> str:
    """Return the pod IP address of a unit.

    Args:
        juju: the Jubilant instance.
        unit: the unit name.

    Returns:
        the IPv4 address of the unit's eth0 interface.

    Raises:
        AssertionError: if the address cannot be determined.
    """
    try:
        task = juju.exec(
            "ip -o -4 addr show dev eth0 | grep -oP 'inet \\K[^/]+'", unit=unit, wait=10
        )
    except jubilant.TaskError as exc:
        raise AssertionError(
            f"Failed to get IP of unit {unit}: {exc.task.stderr or exc.task.stdout}"
        ) from exc
    assert task.stdout.strip(), f"Failed to get IP of unit {unit}: empty output"
    return task.stdout.strip()


def append_wazuh_alert(juju: jubilant.Juju, unit: str, event_token: str) -> None:
    """Append an indexable event to the alerts file watched by Filebeat."""
    timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")
    event = json.dumps(
        {
            "timestamp": f"{timestamp[:-3]}+0000",
            "rule": {
                "level": 3,
                "description": "Filebeat persistence integration test",
                "id": "100001",
                "firedtimes": 1,
                "groups": ["integration_test"],
            },
            "agent": {"id": "000", "name": "wazuh-server"},
            "manager": {"name": "wazuh-server"},
            "id": str(int(datetime.datetime.now().timestamp() * 1000)),
            "full_log": event_token,
            "decoder": {"name": "integration-test"},
            "location": "integration-test",
        }
    )
    encoded_event = base64.b64encode(f"{event}\n".encode()).decode()
    command = (
        "PEBBLE_SOCKET=/charm/containers/wazuh-server/pebble.socket "
        "/charm/bin/pebble exec -- sh -c "
        f"'printf %s {encoded_event} | base64 -d >> /var/ossec/logs/alerts/alerts.json'"
    )
    try:
        juju.exec(command, unit=unit, wait=10)
    except jubilant.TaskError as exc:
        raise RuntimeError(exc.task.stderr or exc.task.results) from exc

    try:
        juju.exec(
            f"{command.rsplit(' sh -c ', 1)[0]} grep -F -- {event_token} "
            "/var/ossec/logs/alerts/alerts.json",
            unit=unit,
            wait=10,
        )
    except jubilant.TaskError as exc:
        raise RuntimeError(
            "Filebeat checkpoint failed: appended event is absent from alerts.json: "
            f"{exc.task.stderr or exc.task.results}"
        ) from exc


def filebeat_diagnostics(juju: jubilant.Juju, unit: str, event_token: str) -> str:
    """Collect Filebeat state when an event does not reach the Indexer."""
    command = (
        "PEBBLE_SOCKET=/charm/containers/wazuh-server/pebble.socket "
        "/charm/bin/pebble services filebeat; "
        "PEBBLE_SOCKET=/charm/containers/wazuh-server/pebble.socket "
        "/charm/bin/pebble exec -- sh -c '"
        'echo "=== effective input config ==="; '
        '/usr/bin/filebeat export config 2>&1 | grep -A8 -B2 -E "module: wazuh|alerts:|paths:"; '
        'echo "=== alerts file ==="; '
        "stat /var/ossec/logs/alerts/alerts.json 2>&1; "
        f"grep -F -- {event_token} /var/ossec/logs/alerts/alerts.json 2>&1; "
        'echo "=== registry references ==="; '
        "grep -R -a -F alerts.json /var/lib/filebeat/registry 2>&1 || true; "
        'echo "=== recent Filebeat logs ==="; '
        "tail -n 100 /var/log/filebeat/filebeat* 2>&1 || true'"
    )
    try:
        task = juju.exec(command, unit=unit, wait=30)
    except jubilant.TaskError as exc:
        task = exc.task
    return "\n".join(part for part in (task.stdout, task.stderr) if part)


def count_indexed_events(endpoint: str, password: str, event_token: str) -> int:
    """Return the number of Wazuh documents containing an event token."""
    response = requests.post(  # nosec: integration endpoint uses a generated CA
        f"{endpoint}/wazuh-*/_count",
        auth=("admin", password),
        json={"query": {"simple_query_string": {"query": f'"{event_token}"'}}},
        timeout=10,
        verify=False,
    )
    response.raise_for_status()
    return int(response.json()["count"])


def refresh_wazuh_indices(endpoint: str, password: str) -> None:
    """Make recently indexed Wazuh documents visible to subsequent searches."""
    response = requests.post(  # nosec: integration endpoint uses a generated CA
        f"{endpoint}/wazuh-*/_refresh",
        auth=("admin", password),
        timeout=10,
        verify=False,
    )
    response.raise_for_status()


@retry(
    retry=retry_if_result(lambda count: count == 0),
    stop=stop_after_delay(120),
    wait=wait_fixed(5),
)
def wait_for_indexed_event(endpoint: str, password: str, event_token: str) -> int:
    """Wait until at least one document containing an event token is indexed."""
    return count_indexed_events(endpoint, password, event_token)


def get_k8s_service_address(juju: jubilant.Juju, service_name: str) -> str:
    """Get the address of a LoadBalancer Kubernetes service using kubectl.

    Args:
        juju: the Jubilant instance of the Kubernetes model.
        service_name: The name of the Kubernetes service.

    Returns:
        The LoadBalancer service address as a string.
    """
    # sh.kubectl.get.service actually exists
    return sh.kubectl.get.service(  # pylint: disable=no-member
        service_name,
        namespace=model_name(juju),
        o="jsonpath={.status.loadBalancer.ingress[0].ip}",
    )


def send_syslog_over_tls(
    message: str,
    host: str,
    server_ca: str,
    valid_cn: bool,
) -> bool:
    """Send a syslog message over TLS.

    Args:
        message: the message to send.
        host: the rsyslog server to connect to.
        server_ca: the CA to authenticate the server.
        valid_cn: should the syslog client have a valid CN.

    Returns:
        bool: True if no error occurred from the client perspective.
              It doesn't mean the message has been accepted on the server.
    """
    test_dir = Path(__file__).parent
    context = ssl.create_default_context(cadata=server_ca)

    client_type = "good"
    if not valid_cn:
        client_type = "bad"

    context.load_cert_chain(
        certfile=test_dir / f"certs/{client_type}-client.crt",
        keyfile=test_dir / f"certs/{client_type}-client.key",
    )
    context.check_hostname = False

    with (
        socket.create_connection((host, 6514)) as sock,
        context.wrap_socket(sock, server_hostname=host) as tls_sock,
    ):
        syslog_message = f"test-client testlogger: {message}\n"
        tls_sock.sendall(syslog_message.encode("utf-8"))
        return True

    return False


def get_wazuh_ip(juju: jubilant.Juju) -> str:
    """Returns Wazuh server IP.

    Args:
        juju: the Jubilant instance of the model containing wazuh-server.

    Returns:
        str: the IP of the Wazuh server.

    Raises:
        RuntimeError: if the Wazuh server is unreachable.
    """
    address = juju.status().apps["wazuh-server"].units["wazuh-server/0"].address
    if not address:
        raise RuntimeError("Wazuh server is down, no IP found.")
    return address


def found_in_logs(juju: jubilant.Juju, pattern: str, unit_name: str, timeout: float = 0.0) -> bool:
    """Grep logs on the server to see if a pattern is found.

    Args:
        juju: the Jubilant instance of the model containing the unit.
        pattern: the pattern to look for
        unit_name: the name of the unit.
        timeout: seconds to keep polling if not found immediately. Defaults to 0 (single check).

    Returns:
        bool: True if the pattern was found
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            juju.exec(
                f"{PEBBLE_EXEC} -- sh -c "
                f"'grep -F -- {pattern} /var/log/collectors/rsyslog/rsyslog-*.log'",
                unit=unit_name,
                wait=30,
            )
            return True
        except jubilant.TaskError as exc:
            if exc.task.return_code != 1:
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            time.sleep(min(1.0, remaining))


def configure_single_node(machine_model: str) -> None:
    """Call the shell helper to configure wazuh-indexer for single node mode

    Args:
        machine_model: name of the machine model, including its controller, to switch to
    """
    logger.info("Configure single node")
    sh.bash(  # pylint: disable=too-many-function-args
        Path(__file__).parent / "config_single_node_index.sh",
        machine_model,
    )


def _pem(certificate: x509.Certificate) -> str:
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _common_name(name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def _certificate(subject, public_key, issuer, signing_key, ca):
    # Key-usage/EKU are omitted on purpose: an absent extension means "unrestricted" in X.509,
    # which keeps these test certificates minimal while still validating against the root.
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(signing_key, hashes.SHA256())
    )


class RsyslogCertificateAuthority:
    """A runtime root+intermediate CA whose signed leaf forms a 3-element chain."""

    def __init__(self) -> None:
        root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root = _certificate(
            _common_name("wazuh-it-root"),
            root_key.public_key(),
            _common_name("wazuh-it-root"),
            root_key,
            True,
        )
        self._intermediate_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._intermediate = _certificate(
            _common_name("wazuh-it-intermediate"),
            self._intermediate_key.public_key(),
            root.subject,
            root_key,
            True,
        )
        self.root_certificate = _pem(root)
        # Issuer chain, ordered intermediate then root. manual-tls-certificates requires the full
        # chain to be ordered leaf to root, so the signed leaf is prepended when providing it.
        self.ca_chain_pem = _pem(self._intermediate) + _pem(root)

    def sign_csr(self, csr_pem: str) -> str:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        leaf = _certificate(
            csr.subject,
            csr.public_key(),
            self._intermediate.subject,
            self._intermediate_key,
            False,
        )
        return _pem(leaf)


def provision_rsyslog_certificates(
    juju: jubilant.Juju, ca: RsyslogCertificateAuthority, timeout: float = 180.0
) -> int:
    """Sign every outstanding rsyslog CSR through manual-tls-certificates (it never auto-issues).

    Polls until at least one certificate has been provided and none remain outstanding.
    """
    unit = "manual-tls-certificates/0"
    deadline = time.monotonic() + timeout
    num_provided = 0
    while True:
        results = juju.run(unit, "get-outstanding-certificate-requests").results
        requests = json.loads(results["result"])
        for request in requests:
            leaf = ca.sign_csr(request["csr"])
            juju.run(
                unit,
                "provide-certificate",
                {
                    "relation-id": request["relation_id"],
                    "certificate-signing-request": _b64(request["csr"]),
                    "certificate": _b64(leaf),
                    "ca-certificate": _b64(ca.root_certificate),
                    "ca-chain": _b64(leaf + ca.ca_chain_pem),
                },
            )
            num_provided += 1
        if num_provided and not requests:
            return num_provided
        if time.monotonic() >= deadline:
            raise TimeoutError(
                f"Provided only {num_provided} rsyslog certificate(s) before timeout"
            )
        time.sleep(5)
