# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

# pylint detects the patches states as duplicate code
# pylint: disable=duplicate-code

"""Certificates observer unit tests."""

import dataclasses
import datetime
import ipaddress
import json
import secrets
from unittest.mock import Mock

import ops
import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from ops.testing import Context, Harness, Manager, Relation, Secret
from ops.testing import State as ScenarioState

import state
from certificates_observer import RELATION_NAME, SECRET_LABEL, CertificatesObserver

JUJU_VERSION = "3.6.29"

REQUIRER_METADATA = """
name: observer-charm
requires:
  certificates:
    interface: tls-certificates
  ingress:
    interface: traefik_route
"""


class ObservedCharm(state.CharmBaseWithState):
    """Class for requirer charm testing.

    Attrs:
        master_fqdn: the FQDN for unit 0.
        state: the charm state.
        units_fqdns: the charm units' FQDNs.x
    """

    def __init__(self, *args):
        """Construct.

        Args:
            args: Variable list of positional arguments passed to the parent constructor.
        """
        super().__init__(*args)
        certificates = CertificatesObserver(self)
        self.certificates = certificates
        self.count = 0

    def reconcile(self, _: ops.HookEvent) -> None:
        """Reconcile the configuration with charm state."""
        self.count = self.count + 1

    @property
    def units_fqdns(self) -> list[str]:
        """Retrieve the FQDNs of the charm units.

        Returns: a list of FQDNs.
        """
        return []

    @property
    def master_fqdn(self) -> str:
        """Get the FQDN for the unit 0.

        Returns: the FQDN for the unit 0.
        """
        return "host1.example"

    @property
    def external_hostname(self) -> str:
        """Return the hostname used for certificate requests."""
        return "host1.example"

    @property
    def state(self) -> state.State | None:
        """The charm state."""
        password = secrets.token_hex()
        api_credentials = {
            "wazuh": secrets.token_hex(),
            "wazuh-wui": secrets.token_hex(),
            "prometheus": secrets.token_hex(),
        }
        cluster_key = secrets.token_hex(16)
        return state.State(
            agent_password=None,
            api_credentials=api_credentials,
            rsyslog_public_cert="certificate",
            cluster_key=cluster_key,
            indexer_endpoints=["10.0.0.1"],
            filebeat_username="user1",
            filebeat_password=password,
            filebeat_ca="root_ca",
            wazuh_config=state.WazuhConfig(
                api_credentials=api_credentials,
                custom_config_repository=None,
                custom_config_ssh_key=None,
                logs_ca_cert="fakeca",
            ),
            custom_config_ssh_key=None,
        )


def test_on_certificates_relation_joined(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: instantiate a charm implementing the certificates relation.
    act: integrate the charm leveraging the certificates integration.
    assert: assert: a new certificate unit is requested and the charms reaches active status.
    """
    harness = Harness(ObservedCharm, meta=REQUIRER_METADATA)
    harness.begin_with_initial_hooks()
    harness.add_relation(RELATION_NAME, "certificates-provider")
    relation = harness.charm.framework.model.get_relation(RELATION_NAME, 0)
    mock = Mock()
    monkeypatch.setattr(
        harness.charm.certificates.certificates, "request_certificate_creation", mock
    )
    monkeypatch.setattr(harness.charm.certificates, "get_csr", lambda: b"csr")

    harness.charm.on.certificates_relation_joined.emit(relation)

    mock.assert_called_once_with(certificate_signing_request=b"csr")
    assert ops.WaitingStatus.name == harness.charm.unit.status.name


def test_on_certificate_available() -> None:
    """
    arrange: instantiate a charm implementing the certificates relation.
    act: integrate the charm leveraging the certificates integration and trigger an available
        certificate event.
    assert: the reconcile method is called.
    """
    harness = Harness(ObservedCharm, meta=REQUIRER_METADATA)
    harness.begin_with_initial_hooks()
    harness.add_relation(RELATION_NAME, "certificates-provider")

    harness.charm.certificates.certificates.on.certificate_available.emit(
        certificate_signing_request="csr",
        certificate="certificate",
        ca="ca",
        chain=[],
    )

    assert harness.charm.count == 1


def test_on_certificate_expired(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: instantiate a charm implementing the certificates relation.
    act: integrate the charm leveraging the certificates integration and trigger an expiring
        certificate event.
    assert: a certificate renewal is requested with a freshly generated CSR (not the stale one
        that produced the soon-to-expire certificate) and the charm reaches waiting status.
    """
    harness = Harness(ObservedCharm, meta=REQUIRER_METADATA)
    harness.set_leader(True)
    harness.begin_with_initial_hooks()
    harness.add_relation(RELATION_NAME, "certificates-provider")
    harness.charm.app.add_secret({"key": "key", "csr": "old_csr"}, label=SECRET_LABEL)
    mock = Mock()
    monkeypatch.setattr(
        harness.charm.certificates.certificates, "request_certificate_renewal", mock
    )
    monkeypatch.setattr(
        harness.charm.certificates,
        "get_csr",
        lambda: b"old_csr",
    )
    monkeypatch.setattr(
        harness.charm.certificates, "_generate_certificate_signing_request", lambda *_: b"csr"
    )

    harness.charm.certificates.certificates.on.certificate_expiring.emit(
        certificate="certificate", expiry="2024-04-04"
    )

    mock.assert_called_once_with(
        old_certificate_signing_request=b"old_csr",
        new_certificate_signing_request=b"csr",
    )
    assert ops.WaitingStatus.name == harness.charm.unit.status.name


def test_on_certificate_invalidated(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: instantiate a charm implementing the certificates relation.
    act: integrate the charm leveraging the certicicates integration and trigger an invalidated
        certificate event.
    assert: a new certificate unit is requested and the charms reaches waiting status
    """
    harness = Harness(ObservedCharm, meta=REQUIRER_METADATA)
    harness.set_leader(True)
    harness.begin_with_initial_hooks()

    harness.add_relation(RELATION_NAME, "certificates-provider")
    harness.charm.app.add_secret({"key": "key", "csr": "old_csr"}, label=SECRET_LABEL)
    mock = Mock()
    monkeypatch.setattr(
        harness.charm.certificates.certificates, "request_certificate_renewal", mock
    )
    monkeypatch.setattr(
        harness.charm.certificates,
        "get_csr",
        lambda: b"old_csr",
    )
    monkeypatch.setattr(
        harness.charm.certificates, "_generate_certificate_signing_request", lambda *_: b"csr"
    )

    harness.charm.certificates.certificates.on.certificate_invalidated.emit(
        reason="revoked",
        certificate_signing_request="csr",
        certificate="certificate",
        ca="ca",
        chain=[],
    )

    mock.assert_called_once_with(
        old_certificate_signing_request=b"old_csr",
        new_certificate_signing_request=b"csr",
    )
    assert ops.WaitingStatus.name == harness.charm.unit.status.name


def test_get_csr_renewal_does_not_rotate_private_key() -> None:
    """
    arrange: instantiate a charm implementing the certificates relation as leader, generating
        an initial private key and CSR.
    act: request a renewed CSR (renew=True).
    assert: the CSR content changes but the private key backing it is left untouched, so the
        certificate currently deployed (signed with the original key) is not invalidated while
        the renewed certificate is still being issued.
    """
    harness = Harness(ObservedCharm, meta=REQUIRER_METADATA)
    harness.set_leader(True)
    harness.begin_with_initial_hooks()
    harness.add_relation(RELATION_NAME, "certificates-provider")

    observer = harness.charm.certificates
    original_csr = observer._get_certificate_signing_request(
        subject="host1.example", label="certificates-secret", renew=False
    )
    original_key = observer.get_private_key()

    renewed_csr = observer._get_certificate_signing_request(
        subject="host1.example", label="certificates-secret", renew=True
    )
    renewed_key = observer.get_private_key()

    assert renewed_csr != original_csr
    assert renewed_key == original_key
    assert (
        observer._get_certificate_signing_request(
            subject="host1.example", label=SECRET_LABEL, renew=False
        )
        == renewed_csr
    )


@pytest.mark.parametrize("leader,renew", [(True, False), (False, False), (False, True)])
@pytest.mark.parametrize("getter,field", [("get_csr", "csr"), ("get_private_key", "key")])
def test_secret_reads_use_latest_revision(
    leader: bool, renew: bool, getter: str, field: str
) -> None:
    """
    arrange: the unit tracks an old revision of the shared key/CSR secret.
    act: read the CSR or key, including a renewal request on a non-leader.
    assert: the latest value is returned without creating a secret revision.
    """
    latest = {"key": "latest-key", "csr": "renewed-csr"}
    secret = Secret(
        tracked_content={"key": "old-key", "csr": "original-csr"},
        latest_content=latest,
        owner="app",
        label=SECRET_LABEL,
    )
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)
    with Manager(ctx, ctx.on.start(), ScenarioState(leader=leader, secrets={secret})) as manager:
        observer = manager.charm.certificates
        expected = latest[field].encode() if field == "csr" else latest[field]
        for _ in range(3):
            assert getattr(observer, getter)(renew=renew) == expected
        output = manager.run()
    output_secret = output.get_secret(label=SECRET_LABEL)
    assert output_secret.latest_content == latest
    assert output_secret._latest_revision == secret._latest_revision


@pytest.mark.parametrize("content", [None, {"key": "existing-key"}])
def test_non_leader_waits_for_missing_csr(
    monkeypatch: pytest.MonkeyPatch, content: dict[str, str] | None
) -> None:
    """
    arrange: a non-leader has no shared CSR yet.
    act: request a CSR.
    assert: it waits for the leader without generating or writing secret content.
    """
    generate_csr = Mock()
    monkeypatch.setattr("certificates_observer.certificates.generate_csr", generate_csr)
    shared_secrets = {Secret(content, owner="app", label=SECRET_LABEL)} if content else set()
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)
    with Manager(ctx, ctx.on.start(), ScenarioState(secrets=shared_secrets)) as manager:
        with pytest.raises(state.IncompleteStateError, match="leader"):
            manager.charm.certificates.get_csr()
        generate_csr.assert_not_called()


def test_private_key_renewal_preserves_latest_csr(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: the leader tracks a stale CSR and private key.
    act: renew the key.
    assert: the new key is returned and persisted without overwriting the latest CSR.
    """
    secret = Secret(
        tracked_content={"key": "old-key", "csr": "original-csr"},
        latest_content={"key": "current-key", "csr": "renewed-csr"},
        owner="app",
        label=SECRET_LABEL,
    )
    monkeypatch.setattr(
        "certificates_observer.certificates.generate_private_key", lambda: b"new-key"
    )
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)
    with Manager(ctx, ctx.on.start(), ScenarioState(leader=True, secrets={secret})) as manager:
        assert manager.charm.certificates.get_private_key(renew=True) == "new-key"
        assert manager.charm.model.get_secret(label=SECRET_LABEL).peek_content() == {
            "key": "new-key",
            "csr": "renewed-csr",
        }


def test_csr_renewal_preserves_latest_private_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: the leader tracks an old key and CSR.
    act: renew the CSR.
    assert: it is signed with the latest key, which remains unchanged in the output secret.
    """
    secret = Secret(
        tracked_content={"key": "old-key", "csr": "original-csr"},
        latest_content={"key": "current-key", "csr": "current-csr"},
        owner="app",
        label=SECRET_LABEL,
    )
    generate_csr = Mock(return_value=b"renewed-csr")
    monkeypatch.setattr("certificates_observer.certificates.generate_csr", generate_csr)
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)
    with Manager(ctx, ctx.on.start(), ScenarioState(leader=True, secrets={secret})) as manager:
        assert manager.charm.certificates.get_csr(renew=True) == b"renewed-csr"
        output = manager.run()
    generate_csr.assert_called_once_with(
        private_key=b"current-key", subject="host1.example", sans_dns=["host1.example"]
    )
    assert output.get_secret(label=SECRET_LABEL).latest_content == {
        "key": "current-key",
        "csr": "renewed-csr",
    }


@pytest.mark.parametrize("fails", [False, True])
def test_renewal_persists_csr_only_after_success(
    monkeypatch: pytest.MonkeyPatch, fails: bool
) -> None:
    """
    arrange: a leader has a CSR and a renewal request may fail.
    act: request renewal.
    assert: the stored CSR changes only after the request succeeds.
    """
    content = {"key": "current-key", "csr": "current-csr"}
    secret = Secret(content, owner="app", label=SECRET_LABEL)
    monkeypatch.setattr("certificates_observer.certificates.generate_csr", lambda **_: b"new-csr")
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)
    with Manager(ctx, ctx.on.start(), ScenarioState(leader=True, secrets={secret})) as manager:

        def request_renewal(**kwargs):
            assert kwargs == {
                "old_certificate_signing_request": b"current-csr",
                "new_certificate_signing_request": b"new-csr",
            }
            assert manager.charm.model.get_secret(label=SECRET_LABEL).peek_content() == content
            if fails:
                raise RuntimeError("Renewal request failed")

        request = Mock(side_effect=request_renewal)
        monkeypatch.setattr(
            manager.charm.certificates.certificates, "request_certificate_renewal", request
        )
        if fails:
            with pytest.raises(RuntimeError, match="Renewal request failed"):
                manager.charm.certificates._request_certificate_renewal()
        else:
            manager.charm.certificates._request_certificate_renewal()
        output = manager.run()
    request.assert_called_once()
    output_secret = output.get_secret(label=SECRET_LABEL)
    assert output_secret.latest_content == {
        "key": "current-key",
        "csr": "current-csr" if fails else "new-csr",
    }
    assert output_secret._latest_revision == (1 if fails else 2)


@pytest.mark.parametrize("content", [None, {"csr": "existing-csr"}, {"key": ""}])
def test_non_leader_waits_for_missing_private_key(content: dict[str, str] | None) -> None:
    """
    arrange: a follower has no usable shared private key.
    act: read the private key.
    assert: it reports incomplete state instead of returning an empty key.
    """
    shared_secrets = {Secret(content, owner="app", label=SECRET_LABEL)} if content else set()
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)
    with Manager(ctx, ctx.on.start(), ScenarioState(secrets=shared_secrets)) as manager:
        with pytest.raises(state.IncompleteStateError, match="leader"):
            manager.charm.certificates.get_private_key()
        output = manager.run()
    assert output.secrets == shared_secrets


@pytest.mark.parametrize("handler", ["_on_certificate_expiring", "_on_certificate_invalidated"])
@pytest.mark.parametrize("leader", [False, True])
def test_renewal_handlers_do_not_defer(
    monkeypatch: pytest.MonkeyPatch, handler: str, leader: bool
) -> None:
    """
    arrange: a follower or a leader not ready to renew receives a renewal event.
    act: handle the event.
    assert: followers do not request renewal; unready leaders wait without deferring.
    """
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)
    with Manager(ctx, ctx.on.start(), ScenarioState(leader=leader)) as manager:
        request = Mock(side_effect=state.IncompleteStateError("Not ready"))
        monkeypatch.setattr(manager.charm.certificates, "_request_certificate_renewal", request)
        event = Mock(certificate="certificate")
        getattr(manager.charm.certificates, handler)(event)
        event.defer.assert_not_called()
        if leader:
            request.assert_called_once()
            assert isinstance(manager.charm.unit.status, ops.WaitingStatus)
        else:
            request.assert_not_called()


@pytest.mark.parametrize("trigger", ["update_status", "ingress_changed"])
@pytest.mark.parametrize("leader", [False, True])
def test_initial_request_retries_without_deferral(
    monkeypatch: pytest.MonkeyPatch, leader: bool, trigger: str
) -> None:
    """
    arrange: a unit cannot request a certificate until the leader's CSR or hostname is ready.
    act: join the relation, then run update-status or change the ingress relation once the
        missing state is available.
    assert: no event is deferred and the certificate is requested on the later hook.
    """
    relation = Relation(RELATION_NAME, remote_app_name="certificates-provider")
    ingress = Relation("ingress", remote_app_name="traefik")
    monkeypatch.setattr(
        ObservedCharm, "external_hostname", property(lambda _: None if leader else "host1.example")
    )
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)
    output = ctx.run(
        ctx.on.relation_joined(relation),
        ScenarioState(leader=leader, relations={relation, ingress}),
    )
    assert isinstance(output.unit_status, ops.WaitingStatus)
    assert not output.deferred

    monkeypatch.setattr(ObservedCharm, "external_hostname", property(lambda _: "host1.example"))
    secret = Secret({"key": "current-key", "csr": "current-csr"}, owner="app", label=SECRET_LABEL)
    event = (
        ctx.on.update_status() if trigger == "update_status" else ctx.on.relation_changed(ingress)
    )
    output = ctx.run(
        event,
        ScenarioState(leader=leader, relations={relation, ingress}, secrets={secret}),
    )
    requests = json.loads(
        output.get_relation(relation.id).local_unit_data["certificate_signing_requests"]
    )
    assert requests == [{"certificate_signing_request": "current-csr", "ca": False}]
    assert not output.deferred

    output = dataclasses.replace(output, unit_status=ops.ActiveStatus())
    output = ctx.run(ctx.on.update_status(), output)
    assert isinstance(output.unit_status, ops.ActiveStatus)


def _self_signed_certificate() -> str:
    """Generate a PEM certificate for provider relation data.

    Returns: the PEM encoded certificate.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "host1.example")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    return certificate.public_bytes(serialization.Encoding.PEM).decode()


def _provider_data(csr: str, certificate: str, revoked: bool = False) -> dict[str, str]:
    """Build the provider application data publishing a certificate.

    Args:
        csr: the certificate signing request the certificate was issued for.
        certificate: the PEM encoded certificate.
        revoked: whether the certificate is revoked.

    Returns: the provider's application data.
    """
    return {
        "certificates": json.dumps(
            [
                {
                    "certificate_signing_request": csr,
                    "certificate": certificate,
                    "ca": "ca",
                    "chain": ["ca"],
                    "revoked": revoked,
                }
            ]
        )
    }


def _recording_reconcile(recorder: Mock):
    """Build a reconcile handler recording its events.

    Args:
        recorder: the mock called with each handled event.

    Returns: a handler named `reconcile`, as the framework resolves observers by name.
    """

    def reconcile(_: ObservedCharm, event: ops.EventBase) -> None:
        """Record the event.

        Args:
            event: the handled event.
        """
        recorder(event)

    return reconcile


def _requests(output: ScenarioState, relation: Relation) -> list[str]:
    """Read the CSRs a unit has requested.

    Args:
        output: the state after the run.
        relation: the certificates relation.

    Returns: the requested CSRs.
    """
    data = output.get_relation(relation.id).local_unit_data
    return [
        request["certificate_signing_request"]
        for request in json.loads(data.get("certificate_signing_requests", "[]"))
    ]


@pytest.mark.parametrize("already_requested", [False, True])
def test_retry_processes_already_published_certificate(
    monkeypatch: pytest.MonkeyPatch, already_requested: bool
) -> None:
    """
    arrange: the provider already published a certificate for the leader's shared CSR.
    act: a follower retries on update-status, with or without having requested the CSR yet.
    assert: the follower requests the CSR if needed and reconciles with the certificate once.
    """
    certificate = _self_signed_certificate()
    local_unit_data = (
        {
            "certificate_signing_requests": json.dumps(
                [{"certificate_signing_request": "shared-csr", "ca": False}]
            )
        }
        if already_requested
        else {}
    )
    relation = Relation(
        RELATION_NAME,
        remote_app_name="certificates-provider",
        local_unit_data=local_unit_data,
        remote_app_data=_provider_data("shared-csr", certificate),
    )
    secret = Secret({"key": "key", "csr": "shared-csr"}, owner="app", label=SECRET_LABEL)
    reconciled = Mock()
    monkeypatch.setattr(ObservedCharm, "reconcile", _recording_reconcile(reconciled))
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)
    state_in = ScenarioState(leader=False, relations={relation}, secrets={secret})

    output = ctx.run(ctx.on.update_status(), state_in)

    assert _requests(output, relation) == ["shared-csr"]
    reconciled.assert_called_once()
    assert not output.deferred

    reconciled.reset_mock()
    ctx.run(ctx.on.update_status(), output)
    reconciled.assert_not_called()


def test_retry_ignores_revoked_published_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: the provider published a revoked certificate for the shared CSR.
    act: a follower retries on update-status.
    assert: the certificate is not reconciled.
    """
    relation = Relation(
        RELATION_NAME,
        remote_app_name="certificates-provider",
        remote_app_data=_provider_data("shared-csr", _self_signed_certificate(), revoked=True),
    )
    secret = Secret({"key": "key", "csr": "shared-csr"}, owner="app", label=SECRET_LABEL)
    reconciled = Mock()
    monkeypatch.setattr(ObservedCharm, "reconcile", _recording_reconcile(reconciled))
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)

    ctx.run(
        ctx.on.update_status(), ScenarioState(leader=False, relations={relation}, secrets={secret})
    )

    reconciled.assert_not_called()


@pytest.mark.parametrize("leader", [False, True])
def test_retry_removes_obsolete_requests(leader: bool) -> None:
    """
    arrange: a unit still requests a superseded CSR while the shared CSR was renewed.
    act: run update-status.
    assert: only the current shared CSR remains requested.
    """
    relation = Relation(
        RELATION_NAME,
        remote_app_name="certificates-provider",
        local_unit_data={
            "certificate_signing_requests": json.dumps(
                [{"certificate_signing_request": "old-csr", "ca": False}]
            )
        },
    )
    secret = Secret({"key": "key", "csr": "new-csr"}, owner="app", label=SECRET_LABEL)
    ctx = Context(ObservedCharm, meta=yaml.safe_load(REQUIRER_METADATA), juju_version=JUJU_VERSION)

    output = ctx.run(
        ctx.on.update_status(),
        ScenarioState(leader=leader, relations={relation}, secrets={secret}),
    )

    assert _requests(output, relation) == ["new-csr"]


@pytest.mark.parametrize(
    "subject,expected_san_type,expected_san_value",
    [
        ("host1.example", x509.DNSName, "host1.example"),
        ("10.0.0.5", x509.IPAddress, ipaddress.ip_address("10.0.0.5")),
    ],
)
def test_get_csr_includes_subject_as_san(
    subject: str,
    expected_san_type: type,
    expected_san_value: object,
) -> None:
    """
    arrange: instantiate a charm implementing the certificates relation as leader.
    act: request a CSR for a hostname subject and for an IP address subject.
    assert: the subject is also present as a subjectAltName, so TLS clients that require SANs
        (such as Go's crypto/tls) can validate the resulting certificate.
    """
    harness = Harness(ObservedCharm, meta=REQUIRER_METADATA)
    harness.set_leader(True)
    harness.begin_with_initial_hooks()
    harness.add_relation(RELATION_NAME, "certificates-provider")

    observer = harness.charm.certificates
    csr_bytes = observer._get_certificate_signing_request(
        subject=subject, label="certificates-secret", renew=False
    )

    csr = x509.load_pem_x509_csr(csr_bytes)
    san_extension = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    san_values = san_extension.value.get_values_for_type(expected_san_type)

    assert san_values == [expected_san_value]
