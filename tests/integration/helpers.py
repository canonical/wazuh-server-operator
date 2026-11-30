# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""Integration test helpers."""

import asyncio
import base64
import datetime
import json
import logging
import socket
import ssl
import time
from pathlib import Path

import requests
import sh
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from juju.application import Application
from juju.model import Model
from juju.unit import Unit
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


async def get_leader(application: Application) -> Unit:
    """Return the leader unit of an application.

    Args:
        application: the Juju application.

    Returns:
        the leader unit.

    Raises:
        AssertionError: if no leader unit can be found.
    """
    for unit in application.units:
        if await unit.is_leader_from_status():
            return unit
    raise AssertionError(f"Could not find leader unit for application {application.name}")


async def get_api_credentials(unit: Unit) -> dict[str, str]:
    """Fetch the Wazuh API credentials from the Juju secret on a unit.

    Args:
        unit: the unit to run the secret-get command on.

    Returns:
        a map of username to password for each user in the secret.

    Raises:
        AssertionError: if any user's credential cannot be read from the secret.
    """
    credentials: dict[str, str] = {}
    for username in state.WAZUH_USERS:
        action = await unit.run(
            f"secret-get --refresh --label {state.WAZUH_API_CREDENTIAL_SECRET_LABEL} | "
            f"grep -oP '{username}: \\K.*'",
            timeout=10,
        )
        await action.wait()
        if action.results.get("return-code") != 0:
            raise AssertionError(
                f"Failed to read credential for user {username} from the secret: "
                f"{action.results.get('stderr') or action.results.get('stdout')}"
            )
        credentials[username] = action.results["stdout"].strip()
    return credentials


async def get_api_credentials_revision(model: Model) -> int:
    """Return the latest revision of the Wazuh API credentials secret.

    Args:
        model: the Juju model.

    Returns:
        the latest revision number of the secret.

    Raises:
        AssertionError: if the secret is not found.
    """
    secrets = await model.list_secrets()
    for secret in secrets:
        if secret.label == state.WAZUH_API_CREDENTIAL_SECRET_LABEL:
            return secret.latest_revision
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


async def get_unit_ip(unit: Unit) -> str:
    """Return the pod IP address of a unit.

    Args:
        unit: the unit.

    Returns:
        the IPv4 address of the unit's eth0 interface.

    Raises:
        AssertionError: if the address cannot be determined.
    """
    action = await unit.run("ip -o -4 addr show dev eth0 | grep -oP 'inet \\K[^/]+'", timeout=10)
    await action.wait()
    code = action.results.get("return-code")
    stdout = action.results.get("stdout")
    assert code == 0 and stdout, (
        f"Failed to get IP of unit {unit.name}: {action.results.get('stderr') or stdout}"
    )
    return stdout.strip()


async def log_wazuh_api_diagnostics(
    model: Model, unit: Unit, api_ip: str, credentials: dict[str, str]
) -> None:
    """Log information to tell apart a stale secret from an API reset to default users.

    This is best effort and never raises, so it cannot hide the original failure.

    Args:
        model: the Juju model.
        unit: the unit hosting the API.
        api_ip: the IP address of the API.
        credentials: the API credentials read from the secret.
    """
    try:
        logger.error(
            "API diagnostics: secret revision %s", await get_api_credentials_revision(model)
        )
    except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.error("API diagnostics: could not read secret revision: %s", exc)
    for username, details in state.WAZUH_USERS.items():
        for label, password in (
            ("stored", credentials.get(username)),
            ("default", details["default_password"]),
        ):
            if not password:
                continue
            try:
                response = requests.get(  # nosec
                    f"https://{api_ip}:{wazuh.API_PORT}/security/user/authenticate",
                    auth=(username, str(password)),
                    timeout=10,
                    verify=False,
                )
                result: int | str = response.status_code
            except requests.exceptions.RequestException as exc:
                result = repr(exc)
            logger.error("API diagnostics: %s password for %s -> %s", label, username, result)
    try:
        action = await unit.run(
            "PEBBLE_SOCKET=/charm/containers/wazuh-server/pebble.socket /charm/bin/pebble exec -- "
            "ls -l --time-style=full-iso /var/ossec/api/configuration/security/; "
            "PEBBLE_SOCKET=/charm/containers/wazuh-server/pebble.socket /charm/bin/pebble "
            "services",
            timeout=30,
        )
        await action.wait()
        logger.error("API diagnostics: RBAC files and services: %s", action.results)
    except Exception as exc:  # pylint: disable=broad-exception-caught
        logger.error("API diagnostics: could not inspect the container: %s", exc)


async def append_wazuh_alert(unit: Unit, event_token: str) -> None:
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
    action = await unit.run(command, timeout=10)
    await action.wait()
    if action.results.get("return-code") != 0:
        raise RuntimeError(action.results.get("stderr") or action.results)

    action = await unit.run(
        f"{command.rsplit(' sh -c ', 1)[0]} grep -F -- {event_token} "
        "/var/ossec/logs/alerts/alerts.json",
        timeout=10,
    )
    await action.wait()
    if action.results.get("return-code") != 0:
        raise RuntimeError(
            "Filebeat checkpoint failed: appended event is absent from alerts.json: "
            f"{action.results.get('stderr') or action.results}"
        )


async def filebeat_diagnostics(unit: Unit, event_token: str) -> str:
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
    action = await unit.run(command, timeout=30)
    await action.wait()
    return "\n".join(
        part
        for part in (
            action.results.get("stdout"),
            action.results.get("stderr"),
        )
        if part
    )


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
async def wait_for_indexed_event(endpoint: str, password: str, event_token: str) -> int:
    """Wait until at least one document containing an event token is indexed."""
    return await asyncio.to_thread(count_indexed_events, endpoint, password, event_token)


async def get_k8s_service_address(model: Model, service_name: str) -> str:
    """Get the address of a LoadBalancer Kubernetes service using kubectl.

    Args:
        model: the Juju model.
        service_name: The name of the Kubernetes service.

    Returns:
        The LoadBalancer service address as a string.
    """
    # sh.kubectl.get.service actually exists
    return sh.kubectl.get.service(  # pylint: disable=no-member
        service_name, namespace=model.name, o="jsonpath={.status.loadBalancer.ingress[0].ip}"
    )


async def send_syslog_over_tls(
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


async def get_wazuh_ip(model_url: str) -> str:
    """Returns Wazuh server IP
    Not sure why: the applications["wazuh-server"].units[0] returns None.

    Args:
        model_url: model containing wazuh-server in format <controller>:<model>

    Returns:
        str: the IP of the Wazuh server.

    Raises:
        RuntimeError: if the Wazuh server is unreachable.
    """
    output = sh.juju(  # pylint: disable=no-member
        "show-unit",
        "wazuh-server/0",
        "-m",
        model_url,
        format="yaml",
    )
    output = yaml.safe_load(output)["wazuh-server/0"]
    if "address" not in output:
        raise RuntimeError("Wazuh server is down, no IP found.")
    return output["address"]


async def found_in_logs(
    pattern: str, model_name: str, unit_name: str, timeout: float = 0.0
) -> bool:
    """Grep logs on the server to see if a pattern is found.

    Args:
        pattern: the pattern to look for
        model_name: the name of the Juju model.
        unit_name: the name of the unit.
        timeout: seconds to keep polling if not found immediately. Defaults to 0 (single check).

    Returns:
        bool: True if the pattern was found
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            sh.juju.ssh(  # pylint: disable=no-member
                "-m",
                model_name,
                "--container=wazuh-server",
                unit_name,
                f"grep -F -- {pattern} /var/log/collectors/rsyslog/rsyslog.log",
            )
            return True
        except sh.ErrorReturnCode_1:  # pylint: disable=no-member
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            await asyncio.sleep(min(1.0, remaining))


async def configure_single_node(machine_model_name: str) -> None:
    """Call the shell helper to configure wazuh-indexer for single node mode

    Args:
        machine_model_name: name of the machine model to initially switch to
    """
    logger.info("Configure single node")
    sh.bash(  # pylint: disable=too-many-function-args
        Path(__file__).parent / "config_single_node_index.sh",
        machine_model_name,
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
        # Issuer-first (root then intermediate): the order manual-tls-certificates validates.
        self.ca_chain_pem = _pem(root) + _pem(self._intermediate)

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


def _run_manual_tls_action(model_url: str, action: str, *params: str) -> dict:
    output = sh.juju.run(  # pylint: disable=no-member
        "manual-tls-certificates/0", action, *params, "--no-color", model=model_url, format="yaml"
    )
    return yaml.safe_load(output)["manual-tls-certificates/0"]["results"]


async def provision_rsyslog_certificates(
    model_url: str, ca: RsyslogCertificateAuthority, timeout: float = 180.0
) -> int:
    """Sign every outstanding rsyslog CSR through manual-tls-certificates (it never auto-issues).

    Polls until at least one certificate has been provided and none remain outstanding.
    """
    deadline = time.monotonic() + timeout
    num_provided = 0
    while True:
        results = _run_manual_tls_action(model_url, "get-outstanding-certificate-requests")
        requests = json.loads(results["result"])
        for request in requests:
            _run_manual_tls_action(
                model_url,
                "provide-certificate",
                f"relation-id={request['relation_id']}",
                f"certificate-signing-request={_b64(request['csr'])}",
                f"certificate={_b64(ca.sign_csr(request['csr']))}",
                f"ca-certificate={_b64(ca.root_certificate)}",
                f"ca-chain={_b64(ca.ca_chain_pem)}",
            )
            num_provided += 1
        if num_provided and not requests:
            return num_provided
        if time.monotonic() >= deadline:
            raise TimeoutError(
                f"Provided only {num_provided} rsyslog certificate(s) before timeout"
            )
        await asyncio.sleep(5)
