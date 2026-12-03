# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

Each revision is versioned by the date of the revision.

## 2026-12-03

- Fix `mypy` not resolving the charm's own modules, which silently turned cross-module calls
  into `Any` and hid type errors from the lint check. Fix the type errors this uncovered.
- Report a waiting status instead of failing the hook when the Juju API is temporarily
  unavailable while reading the indexer secret.

## 2026-12-02

- Fix Filebeat replaying already indexed alerts after a pod replacement when the logs volume
  is re-attached with a different device number, as happens with the Canonical K8s local
  storage. The fix is applied by a `filebeat-start` wrapper shipped in the rock, which is
  linted with `shellcheck` and `shfmt`.

## 2026-12-01

- Run the integration tests on Canonical K8s instead of MicroK8s.
- Add a Juju 4.1/edge integration test suite alongside Juju 3.6.
- Migrate the integration tests from pytest-operator and python-libjuju to Jubilant
  and pytest-jubilant, which also supports Juju 4.
- Prevent stale secret revisions from reverting renewed certificate signing requests
  and blocking the charm after a restart. The certificate signing request is now read
  from the latest secret revision before being reused.

## 2026-11-24

- Stop the raw rsyslog ingest file (`/var/log/collectors/rsyslog/rsyslog.log`)
  from growing unbounded and filling up the "data" storage volume:
  - rsyslog now writes one file per hour (`rsyslog-YYYY-MM-DD-HH.log`).
  - The charm adds a `<localfile>` block that reads these files to `ossec.conf`,
    unless your custom configuration repository already provides one with the
    location `/var/log/collectors/rsyslog/rsyslog-*.log`, so that it can be
    customised. This also makes Wazuh read the forwarded syslog messages by
    default.
  - A maintenance program, run every 30 seconds through a Pebble check, creates
    each file in advance, deletes it once Wazuh has read it completely, and
    deletes the oldest files, even if unread, when the ingest files use more
    than 80% of the volume.
- Raise Wazuh's internal queue sizes in `local_internal_options.conf`, unless
  already set, so that Wazuh drops fewer events during bursts, such as when it
  reads a backlog from the ingest files after a restart:
  `logcollector.queue_size=220000` and `analysisd.decode_event_queue_size=220000`
  (raw log lines; up to a few hundred MB each while full), and
  `analysisd.archives_queue_size=32768` (analysed events, larger per entry; double
  the default).
- Upgrade notes:
  - Upgrade the charm and the `wazuh-server-image` resource together: the charm
    configures Wazuh to read the hourly files that the new image writes and
    cleans up.
  - The previous `rsyslog.log` file is no longer written to. It is deleted
    automatically only when the ingest files use more than 80% of the volume and
    it has not been written to for an hour; you can delete it manually.
  - If your `custom-config-repository` overrides `etc/rsyslog.d/wazuh.conf`, make
    it write the hourly files described above: a file that still writes to
    `rsyslog.log` keeps growing unbounded.
- Add a Metrics reference page listing the metrics exposed by the Wazuh exporter.
- Update Wazuh manager to 4.14.11.
- Track Wazuh manager patch releases with Renovate.
- Document that the Wazuh indexer, dashboard and server must be upgraded together.

## 2026-11-17

- Avoid rotating the Wazuh API user credentials on every reconcile or restart.
  When the container's API user database is reset, reapply the passwords stored
  in the secret instead of generating new ones. Fixes #450.

## 2026-11-10

- Qualify `master_fqdn`/`units_fqdns` with the Kubernetes namespace and cluster
  domain (`<namespace>.svc.cluster.local`), so `traefik-route` backends resolve
  correctly when Traefik is related cross-model from a different namespace.
- Preserve the stock `var/ossec/etc/internal_options.conf` when a
  `custom-config-repository` does not provide one, while still allowing the
  repository to override it if it does.
- Stop `sync_wazuh_config_files` from failing when the `custom-config-repository`
  does not provide `var/ossec/integrations/` or `var/ossec/etc/shared/default/`.
- Include the subject (ingress hostname or IP) as a subjectAltName in the
  rsyslog server certificate's CSR, so TLS clients that require SANs (such as
  Go's crypto/tls) can validate the certificate.
- Refresh Wazuh API credentials from a single secret-content snapshot on consumer
  reads, and emit data-available events only for usable relation data.
- Preserve recoverable credential-read failures with safe diagnostics.

## 2026-09-16

- Persist Filebeat progress across server pod replacements.

## 2026-06-18

- Add distributed tracing support via `ops[tracing]`. Relates the charm to a Tempo-compatible
  tracing backend through the new `charm-tracing` (interface: `tracing`) and `receive-ca-cert`
  (interface: `certificate_transfer`) optional relations. The `reconcile` function is
  instrumented with a dedicated OpenTelemetry span.

## 2026-04-28

- Add landing pages for how-to and reference section.

## 2025-03-02

- Fix storage definition for Wazuh TF modules.

## 2025-02-27

- Remove `logrotate`.

## 2025-02-18

- Mount storage for /var/ossec/logs.

## 2025-02-13

- Fix API users when pod is restarted.

## 2025-01-09

- Store the complete certificate chain CA certificate from the Wazuh indexer.
- Upgrade the Wazuh Indexer TF module to rev12.

## 2025-12-19

- Add the self-signed-certificates outputs to the Terraform product.

## 2025-12-17

- Moved charm-architecture.md from Explanation to Reference category.

## 2025-11-14

- Upgrade the Juju Terraform provider to version 1.

## 2025-11-14

- Added enable-vulnerability-detection config option.

## 2025-10-15

### Updated

- Remove secret containing the CSR when the certificate integration breaks.

## 2025-10-01

### Updated
<!-- vale Canonical.400-Enforce-inclusive-terms = NO -->
- Use only the master node as backend for API and agent enrollment.
<!-- vale Canonical.400-Enforce-inclusive-terms = YES -->

## 2025-10-14

### Updated

- Export the certificates integration in the TF product.

## 2025-09-16

### Removed

- Support for cross controller relations in the TF product.

## 2025-09-11

### Updated

- Use Juju TF provider 0.22.0.

## 2025-09-10

### Added

- Added clustering support.

### Updated

- Fix an issue causing the rock not to be built.
- Update the Wazuh Grafana dashboard to the one created by @Chiori-Ndukwe.

## 2025-08-25

### Updated

- Lint dependencies.

## 2025-08-20

### Added

- New documentation checks workflow.

## 2025-07-22

### Added

- Loki alert rules.
- Prometheus alert rules.


## 2025-07-17

### Added

- Add terraform output for Open Authorization integration.

## 2025-07-16

### Added

- Adding Grafana dashboard.

## 2025-07-04

### Added

- Adding documentation on how to integrate with COS.
- Adding alive pebble check for the Prometheus exporter.

### Updated

- Update the Prometheus exporter

## 2025-06-30

### Added

- Adding `<endpoint>-relation-departed` hooks for `opensearch_observer`, 
`opencti_connector`, `wazuh_api` and `wazuh_peer` integrations.

## 2025-06-24

### Added

- How to redeploy documentation.

### Updated

- Updated the documentation to reference Canonical Kubernetes instead of MicroK8s.
- Moved the charm status setting logic to the reconcile loop.

## 2025-06-23

### Updated

- Changed exception to blocked status for missing OpenCTI integration.

## 2025-06-19

### Updated

- Modified the CI and `pre_run_script.sh` to use Canonical K8s instead of MicroK8s.

## 2025-06-16

### Updated

- Architecture documentation for clearer diagrams.

### Updated

- Modified the `rsync` command to prevent deletion of excluded directories. 
- Modified the `rsync` command to change ownership to `root:wazuh`. 

## 2025-06-12

### Added

- OpenCTI integration documentation.

## 2025-06-06

### Removed

- All references to `src-docs`.

### Updated

- `CODEOWNERS` file to only have the `/docs` directory monitored by the technical authors.

### Added

- OpenCTI integration with Wazuh server.

## 2025-03-18

### Added

- Changelog added for tracking changes.
