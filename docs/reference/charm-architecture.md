# Charm architecture

The charm design leverages the [sidecar](https://kubernetes.io/blog/2015/06/the-distributed-system-toolkit-patterns/#example-1-sidecar-containers) pattern to allow multiple containers in each pod
with [Pebble](https://ubuntu.com/docs/pebble/) running as the workload
container’s entrypoint.

If you run `kubectl get pods` on a namespace named for the Juju
model you've deployed the Wazuh server charm into, you'll see something like the
following:

```bash
NAME                             READY   STATUS    RESTARTS   AGE
wazuh-server-0                    2/2     Running   0         6h4m
```

This shows there are 2 containers:

1. A [Wazuh server](https://wazuh.com/) container, which
has Wazuh server installed and configured alongside several collectors and
[Filebeat](https://www.elastic.co/beats/filebeat) to ingest and export logs.
2. A sidecar containing Pebble: a lightweight, API-driven process supervisor that is responsible for
configuring processes to run in the workload container and controlling those processes
throughout the workload lifecycle.

## OCI images

We use [Rockcraft](https://ubuntu.com/containers/rockcraft/docs/1/)
to build the OCI image for Wazuh server.
The image is defined in [Wazuh server rock](https://github.com/canonical/wazuh-server-operator/blob/main/rock/rockcraft.yaml) and is published to [Charmhub](https://charmhub.io/), the official repository
of charms.
This is done by publishing a resource to Charmhub as described in the
[Charmcraft how-to guides](https://canonical-charmcraft.readthedocs-hosted.com/en/stable/howto/manage-charms/#publish-a-charm-on-charmhub).

## Wazuh server

Wazuh server is an application controlled by the `/var/ossec/bin/wazuh-control` script. Alongside it, several collectors and a Filebeat instance is deployed to ingest and export the logs.

The Wazuh server listens on ports:

- 1514 and 1515: for the Wazuh agents to connect;
- 55000: to access Wazuh's API.

The collectors deployed are:
- rsyslog, which listens on port 6514 for remote servers to send logs over TLS;

```mermaid
C4Context
title Wazuh reference architecture

Container_Boundary(wazuh-server-container, "Wazuh container") {
  Component(wazuh-filebeat, "Wazuh filebeat", "", "Forwards logs")
  Component(wazuh-server, "Wazuh server", "", "Analyzes logs and events")
  Component(wazuh-rsyslog, "Wazuh rsyslog server", "", "Collects logs")
}

Boundary(storage, "Persistent storage") {
  ComponentDb(collector-data, "Collector data", "", "/var/log/collectors")
  ComponentDb(wazuh-logs, "Wazuh logs", "", "/var/ossec/logs")
  ComponentDb(filebeat-data, "Filebeat data", "", "/var/lib/filebeat")
}

Rel(wazuh-rsyslog, collector-data, "Writes collected logs")
Rel(collector-data, wazuh-server, "Provides collected logs")
Rel(wazuh-server, wazuh-logs, "Writes analyzed logs")
Rel(wazuh-logs, wazuh-filebeat, "Provides alerts")
Rel(wazuh-filebeat, filebeat-data, "Stores checkpoints")

```

The workload that this container is running is defined in the [Wazuh server rock](https://github.com/canonical/wazuh-server-operator/blob/main/rock/rockcraft.yaml).

## Storage

The Wazuh server charm mounts [filesystem type storage](https://canonical.com/juju/docs/juju-cli/3.6/reference/storage/#defining-storage) at the following paths:

- `/var/log/collectors` stores incoming rsyslog logs, in one file per hour
  (`rsyslog/rsyslog-YYYY-MM-DD-HH.log`). A maintenance program run every 30 seconds
  by a Pebble check creates each file in advance, deletes it once Wazuh has read it completely, and
  deletes the oldest files, even if unread, when the ingest files use more than
  80% of the volume.
- `/var/ossec/logs` stores logs produced by Wazuh.
- `/var/lib/filebeat` stores Filebeat checkpoints and other runtime state so log processing can resume after a pod replacement.

Filebeat 7.10 identifies a file by its inode and the device number of the volume holding it. A
volume can be attached to a replacement pod with a different device number, for example when
backed by loop devices, which would make Filebeat consider `alerts.json` a new file and replay
all alerts. Filebeat is started through the `/usr/local/bin/filebeat-start` wrapper shipped in the
rock. Before starting Filebeat, it rewrites the device number stored in the Filebeat registry to
the current device number of `/var/ossec/logs`.

### Storage considerations

The device number of a volume isn't guaranteed to be stable across pod replacements. It depends
on the storage backend and on how the volume is attached to the node. The following behaviours are
known or expected:

- Loop-backed local storage, such as the `csi-rawfile-default` storage class of Canonical K8s:
  the volume is attached to a new loop device after the pod is deleted, so the device number
  changes. The charm handles this case.
- Network block devices and cloud disks, such as Ceph RBD or cloud provider volumes: the device
  number can change when the volume is re-attached, possibly on a different node. The charm
  handles this case in the same way.
- Host path storage, such as the `microk8s-hostpath` storage class of MicroK8s: the device number is the one of the host file
  system and is stable.

The charm only compensates for a change of the device number. Filebeat still replays alerts if the
inode of `alerts.json` changes, for example after restoring the logs volume from a backup or
replacing it with a new volume while keeping the Filebeat volume. If you do that, expect already
indexed alerts to be indexed again.

A complete fix would need a Filebeat input with path or content based file identity. Wazuh
pins Filebeat to 7.10.2, whose `log` input only supports inode and device identification, so the
charm works around the limitation by rewriting the registry.

## Charm code overview

The `src/charm.py` is the default entry point for a charm and has the
`WazuhOperatorCharm` Python class which inherits from the `CharmBase`.

CharmBase is the base class from which all Charms are formed, defined by [Ops](https://canonical.com/juju/docs/ops/latest/)
(Python framework for developing charms).

See more information in [Charm](https://canonical.com/juju/docs/juju-cli/3.6/reference/charm/).

The `__init__` method guarantees that the charm observes all events relevant to
its operation and handles them.

Take, for example, when a configuration is changed by using the CLI.

1. User runs the command

  ```bash
  juju config wazuh-server custom-config-repository=git+hhtp://github.com/sample-repository.git
  ```

2. A `config-changed` event is emitted
3. Event handlers are defined in the charm's framework observers. An example looks like the following:

```python
self.framework.observe(self.on.config_changed, self._on_config_changed)
```

4. The method `_on_config_changed` will take the necessary actions. 
The actions include waiting for all the relations to be ready and then configuring
the container.
