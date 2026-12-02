# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

"""The Certificates relation observer."""

import ipaddress
import logging

import charms.tls_certificates_interface.v3.tls_certificates as certificates
import ops
from ops.framework import Object

from state import CharmBaseWithState, IncompleteStateError

logger = logging.getLogger(__name__)
RELATION_NAME = "certificates"
EXTERNAL_HOSTNAME_RELATION_NAME = "ingress"
SECRET_LABEL = "certificates-secret"  # nosec


def _subject_alternative_names(subject: str) -> dict[str, list[str]]:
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
        # The external hostname comes from the ingress relation and may arrive after the join.
        self.framework.observe(
            self._charm.on[EXTERNAL_HOSTNAME_RELATION_NAME].relation_changed,
            self._on_certificates_relation_joined,
        )
        # Followers have no event announcing the leader's CSR, so they retry periodically.
        self.framework.observe(self._charm.on.update_status, self._on_certificates_relation_joined)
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

        Raises:
            IncompleteStateError: if the leader has not generated a private key yet.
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
            content = secret.get_content(refresh=True)
            if self._charm.unit.is_leader() and (not content.get("key") or renew):
                private_key = certificates.generate_private_key().decode()
                content["key"] = private_key
                secret.set_content(content=content)
            private_key = content.get("key", "")
        except ops.SecretNotFoundError:
            if self._charm.unit.is_leader():
                logger.debug("Secret for private key not found. One will be generated.")
                private_key = certificates.generate_private_key().decode()
                self._charm.app.add_secret(content={"key": private_key}, label=label)
            else:
                logger.debug("Secret for private key not found and we are not leader.")
        if not private_key:
            raise IncompleteStateError("Waiting for leader to generate a private key.")
        return private_key

    def get_csr(self, renew: bool = False) -> bytes:
        """Fetch the certificate signing request for filebeat.

        Args:
            renew: whether to generate a new certificate signing request.

        Returns: the certificate signing request.

        Raises:
            IncompleteStateError: if the hostname or the leader's CSR is not yet available.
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
        try:
            secret = self._charm.model.get_secret(label=label)
            content = secret.get_content(refresh=True)
        except ops.SecretNotFoundError:
            content = {}
        if content.get("csr") and (not renew or not self._charm.unit.is_leader()):
            return content["csr"].encode("utf-8")
        if not self._charm.unit.is_leader():
            raise IncompleteStateError("Waiting for leader to generate a certificate request.")
        csr = self._generate_certificate_signing_request(subject, label)
        # Private key generation adds the secret on the first call.
        secret = self._charm.model.get_secret(label=label)
        content = secret.get_content(refresh=True)
        content["csr"] = csr.decode("utf-8")
        secret.set_content(content=content)
        return csr

    def _generate_certificate_signing_request(self, subject: str, label: str) -> bytes:
        """Generate a CSR without persisting it.

        Args:
            subject: the subject for the certificate signing request.
            label: the label identifying the private key.

        Returns:
            A new CSR signed with the existing private key.
        """
        return certificates.generate_csr(
            private_key=self._get_private_key(label=label, renew=False).encode(),
            subject=subject,
            **_subject_alternative_names(subject),
        )

    def _request_certificate_renewal(self) -> None:
        """Request renewal before replacing the stored CSR."""
        old_csr = self.get_csr()
        subject = self._charm.external_hostname
        if not subject:
            raise IncompleteStateError("External hostname is not yet present.")
        new_csr = self._generate_certificate_signing_request(subject, SECRET_LABEL)
        self.certificates.request_certificate_renewal(
            old_certificate_signing_request=old_csr,
            new_certificate_signing_request=new_csr,
        )
        secret = self._charm.model.get_secret(label=SECRET_LABEL)
        content = secret.get_content(refresh=True)
        content["csr"] = new_csr.decode("utf-8")
        secret.set_content(content=content)

    def _on_certificates_relation_joined(self, _: ops.HookEvent) -> None:
        """Request a certificate, retrying on later hooks if not yet ready."""
        if not self._charm.model.get_relation(RELATION_NAME):
            return
        try:
            csr = self.get_csr()
            self._remove_obsolete_requests(csr)
            if not self._is_requested(csr):
                self.certificates.request_certificate_creation(certificate_signing_request=csr)
                self._charm.unit.status = ops.WaitingStatus(
                    "Certificates do not exist. Waiting for new certificates to be issued."
                )
            self._process_published_certificate(csr)
        except IncompleteStateError:
            self._charm.unit.status = ops.WaitingStatus("Charm not ready to make a CSR.")

    def _is_requested(self, csr: bytes) -> bool:
        """Check whether this unit already requested a certificate for the CSR.

        Args:
            csr: the certificate signing request.

        Returns:
            True if the CSR is in this unit's relation data.
        """
        return any(
            request.csr == csr.decode().strip()
            for request in self.certificates.get_certificate_signing_requests()
        )

    def _remove_obsolete_requests(self, csr: bytes) -> None:
        """Revoke the unit's requests for CSRs other than the current shared one.

        The provider keeps certificates while any unit requests them, so superseded
        requests must not accumulate when the leader renews the shared CSR.

        Args:
            csr: the current certificate signing request.
        """
        current = csr.decode().strip()
        for request in self.certificates.get_requirer_csrs():
            if request.csr != current:
                self.certificates.request_certificate_revocation(request.csr.encode())

    def _process_published_certificate(self, csr: bytes) -> None:
        """Handle a certificate the provider published before this unit requested its CSR.

        The TLS library only reacts to provider certificates matching this unit's own
        requests when the relation changes, so a certificate already published for the
        shared CSR would otherwise never be picked up by a follower.

        Args:
            csr: the current certificate signing request.
        """
        current = csr.decode().strip()
        label = f"{certificates.LIBID}-{certificates.get_sha256_hex(current)}"
        try:
            self._charm.model.get_secret(label=label)
            return
        except ops.SecretNotFoundError:
            pass
        for certificate in self.certificates.get_provider_certificates():
            if certificate.csr != current or certificate.revoked:
                continue
            self._charm.unit.add_secret(
                {"certificate": certificate.certificate, "csr": certificate.csr}, label=label
            )
            self.certificates.on.certificate_available.emit(
                certificate_signing_request=certificate.csr,
                certificate=certificate.certificate,
                ca=certificate.ca,
                chain=certificate.chain,
            )
            return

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
        if not self._charm.unit.is_leader():
            return
        if event.certificate == self._charm.state.rsyslog_public_cert:
            try:
                self._request_certificate_renewal()
                logger.debug("TLS certificate expiring. Requested renewed certificate.")
                self._charm.unit.status = ops.WaitingStatus(
                    "Certificate expiring. Waiting for new certificate to be issued."
                )
            except IncompleteStateError:
                self._charm.unit.status = ops.WaitingStatus(
                    "Charm not ready to renew expiring certificate."
                )

    def _on_certificate_invalidated(self, event: certificates.CertificateInvalidatedEvent) -> None:
        """Certificate invalidated event handler.

        Args:
            event: the event triggering the handler.
        """
        if not self._charm.unit.is_leader():
            return
        if event.certificate == self._charm.state.rsyslog_public_cert:
            try:
                self._request_certificate_renewal()
                logger.debug("TLS certificate invalidated.")
                self._charm.unit.status = ops.WaitingStatus(
                    "Certificate invalidated. Waiting for new certificate to be issued."
                )
            except IncompleteStateError:
                self._charm.unit.status = ops.WaitingStatus(
                    "Charm not ready to renew the certificate."
                )
