# Resource requirements

This page lists the CPU, memory, storage, software, and network requirements for running
the Wazuh Server charm on Kubernetes.

## Compute

Each unit of the charm runs one Wazuh server instance. The Wazuh documentation
recommends the following resources per instance:

| Resource | Minimum | Recommended |
|----------|---------|-------------|
| CPU      | 2 cores | 8 cores     |
| RAM      | 2 GB    | 4 GB        |

On Kubernetes clouds, Juju treats `mem` and `cpu-power` constraints as upper limits. If the
workload exceeds its memory limit, the container is restarted, so leave headroom above the
recommended memory. For example:

```bash
juju deploy wazuh-server --channel 4.14/stable \
  --constraints "cpu-power=8000 mem=8G"
```

`cpu-power` is measured in thousandths of a CPU core, so `8000` is 8 CPU cores. Kubernetes
doesn't support the `cores` constraint. See the
[Juju constraints reference](https://canonical.com/juju/docs/juju-cli/3.6/reference/constraint/)
and the
[Kubernetes cloud constraints](https://canonical.com/juju/docs/juju-cli/3.6/reference/cloud/list-of-supported-clouds/canonical-kubernetes/#kubernetes-constraints).

If you deploy with the [Terraform product module](../how-to/deploy-to-production.md), set
the same constraints in `wazuh_server.constraints`:

```hcl
wazuh_server = {
  channel     = "4.14/stable"
  constraints = "arch=amd64 cpu-power=8000 mem=8G"
}
```

The module defaults `wazuh_server.constraints` to `arch=amd64`, so keep it when you add
resource constraints. Set the constraints at deployment time: changing them later in
Terraform destroys and recreates the application, including its units.

## Storage

The charm requires three filesystem storage volumes:

| Storage | Mount point | Contents | Guidance |
|---------|-------------|----------|----------|
| `logs` | `/var/ossec/logs` | Wazuh alerts and logs. | The size depends on your alert volume and Wazuh's log rotation settings. The Wazuh documentation estimates 0.1 GB per monitored server, 0.04 GB per monitored workstation, and 0.2 GB per monitored network device for 90 days of alerts. |
| `data` | `/var/log/collectors` | Incoming rsyslog logs, written in hourly files. | Size for the backlog you want to survive while Wazuh is unavailable, for example one day of peak log volume. Files are deleted once Wazuh has read them. When the ingest files use more than 80% of the volume, the oldest files are deleted even if unread. |
| `filebeat-data` | `/var/lib/filebeat` | Filebeat checkpoints and state. | A 1 GB volume is sufficient in most deployments. |

Specify the storage size when you deploy the charm. For example:

```bash
juju deploy wazuh-server --channel 4.14/stable \
  --storage logs=20G \
  --storage data=10G \
  --storage filebeat-data=1G
```

Replace the sizes with values that match your retention and ingestion rate. See the
[Juju storage reference](https://canonical.com/juju/docs/juju-cli/3.6/reference/storage/).

Each unit requires its own storage volumes, so total storage scales with the number of
units.

If you deploy with the [Terraform product module](../how-to/deploy-to-production.md), set
the `wazuh_server.storage` variable instead.

[note]
The vulnerability detection database is unpacked under `/var/ossec/queue/vd` inside the
container, not on a charm storage volume. The space is ephemeral, so the database is
unpacked again when the pod is replaced. If vulnerability detection is enabled, reserve at
least 20 GB of free disk space per unit on the Kubernetes nodes, as the Wazuh documentation
recommends. To turn the feature off, set `enable-vulnerability-detection=false`.
[/note]

## Software and supported architecture

- Juju 3.1 or later, bootstrapped on a Kubernetes cloud.
- A Kubernetes cluster supported by Juju, with a default storage class that can provision
  persistent volumes.
- `amd64` nodes. The Wazuh server OCI image is built for `amd64` only.
- Wazuh 4.14. The `4.14` charm track deploys Wazuh manager 4.14.x. Use the same track for
  the Wazuh Indexer and Wazuh Dashboard charms.

## Network

The charm needs outbound HTTPS access to `cti.wazuh.com` to download the vulnerability
detection feed. See [External access](external-access.md). For inbound ports, see
[Charm architecture](charm-architecture.md).

## More information

For detailed sizing guidance, see the Wazuh documentation for the
[Wazuh server](https://documentation.wazuh.com/4.14/installation-guide/wazuh-server/index.html),
[Wazuh indexer](https://documentation.wazuh.com/4.14/installation-guide/wazuh-indexer/index.html),
[Wazuh dashboard](https://documentation.wazuh.com/4.14/installation-guide/wazuh-dashboard/index.html),
and [Wazuh agent](https://documentation.wazuh.com/4.14/user-manual/agent/agent-enrollment/requirements.html).
