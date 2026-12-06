# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""The Certificates relation observer."""

import ipaddress
import logging
import typing

import charms.tls_certificates_interface.v3.tls_certificates as certificates
import ops
from ops.framework import Object

from state import CharmBaseWithState, IncompleteStateError

logger = logging.getLogger(__name__)
RELATION_NAME = "certificates"
SECRET_LABEL = "certificates-secret"  # nosec


class _SubjectAlternativeNames(typing.TypedDict, total=False):
    """The subjectAltName arguments of `generate_csr`.

    Attributes:
        sans_dns: the DNS subject alternative names.
        sans_ip: the IP subject alternative names.
    """

    sans_dns: list[str]
    sans_ip: list[str]


def _subject_alternative_names(subject: str) -> _SubjectAlternativeNames:
    """Build the subjectAltName CSR arguments matching a certificate's subject.

    Args:
        subject: the CSR's Common Name, either a hostname or an IP address.

    Returns:
        a keyword argument dict for `generate_csr`, using `sans_ip` if the
        subject is an IP address, `sans_dns` otherwise.
    """
    try:
        ipaddress.ip_address(subject)
    except ValueError:
        return {"sans_dns": [subject]}
    return {"sans_ip": [subject]}


class CertificatesObserver(Object):
    """The Certificates relation observer."""

    def __init__(self, charm: CharmBaseWithState):
        """Initialize the observer and register event handlers.

        Args:
            charm: The parent charm to attach the observer to.
        """
        super().__init__(charm, RELATION_NAME)
        self._charm = charm
        self.certificates = certificates.TLSCertificatesRequiresV3(self._charm, RELATION_NAME)
        self.framework.observe(
            self._charm.on.certificates_relation_joined, self._on_certificates_relation_joined
        )
        self.framework.observe(self.certificates.on.certificate_available, self._charm.reconcile)
        self.framework.observe(
            self.certificates.on.certificate_expiring, self._on_certificate_expiring
        )
        self.framework.observe(
            self.certificates.on.certificate_invalidated, self._on_certificate_invalidated
        )
        self.framework.observe(
            self._charm.on.certificates_relation_broken, self._on_certificates_relation_broken
        )

    def get_private_key(self, renew: bool = False) -> str:
        """Fetch the private key for filebeat.

        Args:
            renew: whether to generate a new private key.

        Returns: the private key.
        """
        return self._get_private_key(label=SECRET_LABEL, renew=renew)

    def _get_private_key(self, label: str, renew: bool) -> str:
        """Fetch the private key.

        Args:
            label: the label identifying the private key.
            renew: whether to generate a new private key.

        Returns: the private key.
        """
        private_key = ""
        try:
            secret = self._charm.model.get_secret(label=label)
            content = secret.get_content()
            if self._charm.unit.is_leader() and (not content or renew):
                private_key = certificates.generate_private_key().decode()
                content["key"] = private_key
                if dict(secret.get_content(refresh=True)) != content:
                    secret.set_content(content=content)
            private_key = secret.get_content().get("key", "")
        except ops.SecretNotFoundError:
            if self._charm.unit.is_leader():
                logger.debug("Secret for private key not found. One will be generated.")
                private_key = certificates.generate_private_key().decode()
                self._charm.app.add_secret(content={"key": private_key}, label=label)
            else:
                logger.debug("Secret for private key not found and we are not leader.")
        return private_key

    def get_csr(self, renew: bool = False) -> bytes:
        """Fetch the certificate signing request for filebeat.

        Args:
            renew: whether to generate a new certificate signing request.

        Returns: the certificate signing request.

        Raises:
            IncompleteStateError: if the external hostname is not yet available.
        """
        subject = self._charm.external_hostname
        if not subject:
            raise IncompleteStateError("External hostname is not yet present.")
        return self._get_certificate_signing_request(
            label=SECRET_LABEL,
            subject=subject,
            renew=renew,
        )

    def _get_certificate_signing_request(self, subject: str, label: str, renew: bool) -> bytes:
        """Fetch a certificate signing request.

        Note that requesting a new CSR (renew=True) never rotates the private key: the
        generated CSR already contains a unique random identifier in its subject, so
        re-signing it with the existing key is sufficient to produce a distinct CSR.
        Rotating the key here would desynchronize it from the certificate currently
        deployed and still valid, before its replacement has been issued.

        Args:
            subject: the subject for the certificate signing request.
            label: the label identifying the certificate signing request.
            renew: whether to generate a new certificate signing request.

        Returns: the certificate signing request.
        """
        csr = None
        try:
            secret = self._charm.model.get_secret(label=label)
            content = secret.get_content(refresh=True)
            if "csr" not in content or renew:
                csr = certificates.generate_csr(
                    private_key=self._get_private_key(label=label, renew=False).encode(),
                    subject=subject,
                    **_subject_alternative_names(subject),
                )
            else:
                csr = content["csr"].encode("utf-8")
        except ops.SecretNotFoundError:
            logger.debug("Secret for private key not found. One will be generated.")
            csr = certificates.generate_csr(
                private_key=self._get_private_key(label=label, renew=False).encode(),
                subject=subject,
                **_subject_alternative_names(subject),
            )
        # Private key generation will add the secret when called by the first time
        secret = self._charm.model.get_secret(label=label)
        content = secret.get_content()
        content["csr"] = csr.decode("utf-8")
        if dict(secret.get_content(refresh=True)) != content:
            secret.set_content(content=content)
        return csr

    def _on_certificates_relation_joined(self, event: ops.RelationJoinedEvent) -> None:
        """Relation joined event handler."""
        try:
            self.certificates.request_certificate_creation(
                certificate_signing_request=self.get_csr()
            )
            self._charm.unit.status = ops.WaitingStatus(
                "Certificates do not exist. Waiting for new certificates to be issued."
            )
        except IncompleteStateError:
            self._charm.unit.status = ops.WaitingStatus("Charm not ready to make a CSR.")
            event.defer()

    def _on_certificates_relation_broken(self, _: ops.RelationBrokenEvent) -> None:
        """Relation broken event handler."""
        try:
            secret = self._charm.model.get_secret(label=SECRET_LABEL)
            secret.remove_all_revisions()
        except ops.SecretNotFoundError:
            logger.debug("Secret for private key not found. Skipping deletion.")

    def _on_certificate_expiring(self, event: certificates.CertificateExpiringEvent) -> None:
        """Certificate expiring event handler.

        Args:
            event: the event triggering the handler.
        """
        if event.certificate == self._charm.state.rsyslog_public_cert:
            try:
                self.certificates.request_certificate_renewal(
                    old_certificate_signing_request=self.get_csr(),
                    new_certificate_signing_request=self.get_csr(renew=True),
                )
                logger.debug("TLS certificate expiring. Requested renewed certificate.")
                self._charm.unit.status = ops.WaitingStatus(
                    "Certificate expiring. Waiting for new certificate to be issued."
                )
            except IncompleteStateError:
                self._charm.unit.status = ops.WaitingStatus(
                    "Charm not ready to renew expiring certificate."
                )
                event.defer()

    def _on_certificate_invalidated(self, event: certificates.CertificateInvalidatedEvent) -> None:
        """Certificate invalidated event handler.

        Args:
            event: the event triggering the handler.
        """
        if event.certificate == self._charm.state.rsyslog_public_cert:
            try:
                self.certificates.request_certificate_renewal(
                    old_certificate_signing_request=self.get_csr(),
                    new_certificate_signing_request=self.get_csr(renew=True),
                )
                logger.debug("TLS certificate invalidated.")
                self._charm.unit.status = ops.WaitingStatus(
                    "Certificate invalidated. Waiting for new certificate to be issued."
                )
            except IncompleteStateError:
                self._charm.unit.status = ops.WaitingStatus(
                    "Charm not ready to renew the certificate."
                )
                event.defer()
