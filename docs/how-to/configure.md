# How to customize configuration

The configuration of Wazuh is described in the
[User Manual](https://documentation.wazuh.com/current/user-manual/).

To customize the configuration of your charmed Wazuh, use the
`custom-config-repository` configuration option to reference the repository
where your configuration is stored.

## Configure a custom configuration repository

The URL of this repository should be in the form `git+ssh://git@yourepo@yourref`
where:

- `yourrepo` is the address of your repository.
- `yourref` is a Git reference, typically a tag, to specify the version you want
  to deploy.

For the Wazuh server to be able to retrieve the configuration, we're using the
concept of a deploy key:

1. Create a SSH key pair.
2. Add the private key as a Juju secret and retrieve the secret ID:

```
juju add-secret my-custom-config-ssh-key value=<ssh-key>
juju grant-secret my-custom-config-ssh-key wazuh-server
```

3. Configure your deployment to reference this secret with the
   `custom-config-ssh-key` option.
4. Deploy the public key on your Git server. On GitHub, this can be done in your
   project's `Settings > Security > Deploy Keys`.

## Set up repository content

Your repository should contain configuration files under the same paths you
would expect them to appear on a live server. The following paths are checked:

- `var/ossec`
  - `etc/*.conf` (will delete, except `etc/internal_options.conf`)
  - `etc/decoders/` (recursively, will delete)
  - `etc/rules/` (recursively, will delete)
  - `etc/shared/*.conf` (will delete)
  - `etc/shared/**/*.conf` (will delete)
  - `integrations/` (recursively, will delete)
  - `ruleset/` (recursively)
- `etc/rsyslog.conf`
- `etc/rsyslog.d/` (recursively)
- `usr/share/filebeat/` (recursively)
- `etc/filebeat/` (recursively)

```{important}
At a minimum, your custom configuration repository must include `var/ossec/etc/ossec.conf`. This
file is one of the paths marked "will delete" above: if your repository does
not include it, the existing `ossec.conf` is deleted from the container. This is a known gap
in the current charm code.
```

Files in the repository will be created or will overwrite existing files by the
same path on the container filesystem.

For paths marked "will delete" in the list above, pre-existing files on the
container filesystem will be deleted if they are not in the repository. For all
other paths, pre-existing files will not be deleted - though they may be
overwritten.

### Incoming logs and ingest files

By default, `etc/rsyslog.d/wazuh.conf` writes incoming logs to one file per
hour, `/var/log/collectors/rsyslog/rsyslog-YYYY-MM-DD-HH.log`. The charm
configures Wazuh to read these files and runs the
`/usr/local/bin/rsyslog-ingest-maintenance` program every 30 seconds, through a
Pebble check, to:

- create the current and next hour's files in advance, so that Wazuh reads each
  file from its start;
- delete a file once its hour is over and Wazuh has read it completely;
- delete the oldest finished files, even if Wazuh has not read them yet, when
  the ingest files use more than 80% of the volume.

If your repository overrides `etc/rsyslog.d/wazuh.conf` and still writes
incoming logs to disk, keep writing to
`/var/log/collectors/rsyslog/rsyslog-YYYY-MM-DD-HH.log` (one file per hour, with
these exact names). Otherwise the charm does not configure Wazuh to read your files and does not
clean them up, so they grow until the volume is full. A file that still writes to
the previous `rsyslog.log` is in this situation.

The charm adds a `<localfile>` block that reads the hourly files to
`var/ossec/etc/ossec.conf`, unless your `ossec.conf` already has one whose
`<location>` is exactly `/var/log/collectors/rsyslog/rsyslog-*.log`. A block with
a different location, such as `/var/log/collectors/rsyslog/*.log`, is not
detected: the charm still adds its own block, and Wazuh may read the files twice.
To customise how the files are read, provide your own block with that exact
location and include `<only-future-events max-size="2GB">no</only-future-events>`.
With it, Wazuh resumes from where it stopped after a restart, and only skips the
backlog if it is more than 2GB. Without it, Wazuh reads newly discovered files
from their end and can lose messages.

The charm also raises Wazuh's internal queue sizes in
`var/ossec/etc/local_internal_options.conf`, for the options that your
repository does not already set: `logcollector.queue_size`,
`analysisd.decode_event_queue_size` and `analysisd.archives_queue_size`. Set
them in your own file to use other values.

`etc/internal_options.conf` is never deleted, even if your repository does not
include it: the container always keeps the stock file that matches its Wazuh
version unless you explicitly provide your own `etc/internal_options.conf` in
the repository, in which case it overwrites the stock file as usual.

## Deploy a new configuration

The Wazuh server charm is not watching the repository for changes.

The recommended way to enforce a configuration update on the server is to update
the `custom-config-repository` with the new Git reference to use.

```{note}
While Wazuh server is not watching the repository for changes,
it may pull the repository on specific events, such as a restarts.

That's why it's recommended to refer to an fixed Git reference
to avoid unexpected configuration changes on your deployment.
```
