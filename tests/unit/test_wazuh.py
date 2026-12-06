# Copyright 2025 Canonical Ltd.
# See LICENSE file for licensing details.

# pylint: disable=too-many-locals

"""Wazuh unit tests."""

import os
import secrets
import subprocess  # nosec
import unittest
import unittest.mock
from pathlib import Path
from unittest.mock import ANY, MagicMock, patch

import ops
import pytest
import yaml
from lxml import etree  # nosec
from ops.testing import Harness
from pydantic import AnyUrl

import wazuh

CHARM_METADATA = """
name: wazuh
containers:
  wazuh-server:
"""


@pytest.mark.parametrize("enable_vulnerability_detection", [True, False])
@pytest.mark.parametrize("unit_name", ["wazuh-server/0", "wazuh-server/1"])
def test_update_configuration(
    monkeypatch: pytest.MonkeyPatch, enable_vulnerability_detection: bool, unit_name: str
) -> None:
    """
    arrange: copy the Wazuh configuration files into a container and mock the service restart.
    act: save the master node configuration with a set of indexer IPs for multiple units.
    assert: the IPs have been persisted in the corresponding files.
    """
    indexer_endpoints = ["10.0.0.2:9200", "10.0.0.3:9200"]
    master_ip = "10.1.0.2"
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    exec_process = unittest.mock.MagicMock()
    exec_process.wait_output = unittest.mock.MagicMock(return_value=(0, 0))
    exec_mock = unittest.mock.MagicMock(return_value=exec_process)
    monkeypatch.setattr(container, "exec", exec_mock)
    filebeat_content = Path("tests/unit/resources/filebeat.yml").read_text(encoding="utf-8")
    container.push(wazuh.FILEBEAT_CONFIG_FILE, filebeat_content, make_dirs=True)
    ossec_content = Path("tests/unit/resources/ossec.conf").read_text(encoding="utf-8")
    container.push(wazuh.OSSEC_CONF_PATH, ossec_content, make_dirs=True)

    key = secrets.token_hex(32)
    wazuh.sync_filebeat_config(container, indexer_endpoints)
    wazuh.sync_ossec_conf(
        container,
        indexer_endpoints,
        master_ip,
        unit_name,
        key,
        enable_vulnerability_detection=enable_vulnerability_detection,
    )

    filebeat_config = container.pull(wazuh.FILEBEAT_CONFIG_FILE, encoding="utf-8").read()
    filebeat_config_yaml = yaml.safe_load(filebeat_config)
    assert "output.elasticsearch" in filebeat_config_yaml
    assert "hosts" in filebeat_config_yaml["output.elasticsearch"]
    assert filebeat_config_yaml["output.elasticsearch"]["hosts"] == indexer_endpoints
    ossec_config = container.pull(wazuh.OSSEC_CONF_PATH, encoding="utf-8").read()
    tree = etree.fromstring(f"<root>{ossec_config}</root>")  # nosec
    hosts = tree.xpath("/root/ossec_config/indexer/hosts//host")
    assert len(hosts) == len(indexer_endpoints)
    for idx, host in enumerate(hosts):
        assert host.text == f"https://{indexer_endpoints[idx]}"
    assert (
        unit_name.replace("/", "-") == tree.xpath("/root/ossec_config/cluster/node_name")[0].text
    )
    node_type = tree.xpath("/root/ossec_config/cluster/node_type")[0].text
    assert node_type == "master" if unit_name == "wazuh-server/0" else "worker"
    address = tree.xpath("/root/ossec_config/cluster/nodes/node")[0]
    assert address.text == master_ip
    if enable_vulnerability_detection:
        assert not tree.xpath("/root/ossec_config/vulnerability-detection")
    else:
        assert tree.xpath("/root/ossec_config/vulnerability-detection/enabled")[0].text == "no"
    ingest_localfiles = tree.xpath(
        f"/root/ossec_config/localfile[location='{wazuh.INGEST_LOG_FILES}']"
    )
    assert len(ingest_localfiles) == 1
    assert ingest_localfiles[0].find("log_format").text == "syslog"
    assert ingest_localfiles[0].find("only-future-events").text == "no"


def test_sync_ossec_conf_ingest_localfile_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    arrange: a Wazuh configuration that already has a block reading the ingest files.
    act: sync the Wazuh configuration twice.
    assert: there is a single block reading the ingest files and the second sync changes nothing.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    monkeypatch.setattr(container, "exec", unittest.mock.MagicMock())
    ossec_content = Path("tests/unit/resources/ossec.conf").read_text(encoding="utf-8")
    ossec_content = ossec_content.replace(
        "<placeholder/>",
        "<localfile><log_format>syslog</log_format>"
        f"<location>{wazuh.INGEST_LOG_FILES}</location></localfile>",
    )
    container.push(wazuh.OSSEC_CONF_PATH, ossec_content, make_dirs=True)
    args = (container, ["10.0.0.2:9200"], "10.1.0.2", "wazuh-server/0", secrets.token_hex(32))

    assert wazuh.sync_ossec_conf(*args)
    assert not wazuh.sync_ossec_conf(*args)

    ossec_config = container.pull(wazuh.OSSEC_CONF_PATH, encoding="utf-8").read()
    tree = etree.fromstring(f"<root>{ossec_config}</root>")  # nosec
    assert len(tree.xpath(f"//localfile[location='{wazuh.INGEST_LOG_FILES}']")) == 1


@pytest.mark.parametrize("enable_vulnerability_detection", [True, False])
def test_sync_ossec_conf_is_stable_after_first_sync(
    monkeypatch: pytest.MonkeyPatch, enable_vulnerability_detection: bool
) -> None:
    """
    arrange: a Wazuh configuration without the ingest localfile block.
    act: sync the Wazuh configuration twice.
    assert: only the first sync changes the file, so Wazuh is not restarted needlessly.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    monkeypatch.setattr(container, "exec", unittest.mock.MagicMock())
    ossec_content = Path("tests/unit/resources/ossec.conf").read_text(encoding="utf-8")
    container.push(wazuh.OSSEC_CONF_PATH, ossec_content, make_dirs=True)
    args = (container, ["10.0.0.2:9200"], "10.1.0.2", "wazuh-server/0", secrets.token_hex(32))

    assert wazuh.sync_ossec_conf(
        *args, enable_vulnerability_detection=enable_vulnerability_detection
    )
    assert not wazuh.sync_ossec_conf(
        *args, enable_vulnerability_detection=enable_vulnerability_detection
    )


def test_sync_ossec_conf_preserves_custom_ingest_localfile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    arrange: a Wazuh configuration with a custom block reading the ingest files.
    act: sync the Wazuh configuration.
    assert: the custom block is preserved and no other block reading the ingest files is added.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    monkeypatch.setattr(container, "exec", unittest.mock.MagicMock())
    ossec_content = Path("tests/unit/resources/ossec.conf").read_text(encoding="utf-8")
    ossec_content = ossec_content.replace(
        "<placeholder/>",
        "<localfile><log_format>json</log_format>"
        f"<location>{wazuh.INGEST_LOG_FILES}</location></localfile>",
    )
    container.push(wazuh.OSSEC_CONF_PATH, ossec_content, make_dirs=True)

    wazuh.sync_ossec_conf(
        container, ["10.0.0.2:9200"], "10.1.0.2", "wazuh-server/0", secrets.token_hex(32)
    )

    ossec_config = container.pull(wazuh.OSSEC_CONF_PATH, encoding="utf-8").read()
    tree = etree.fromstring(f"<root>{ossec_config}</root>")  # nosec
    localfiles = tree.xpath(f"//localfile[location='{wazuh.INGEST_LOG_FILES}']")
    assert len(localfiles) == 1
    assert localfiles[0].find("log_format").text == "json"
    assert localfiles[0].find("only-future-events") is None


DEFAULT_INTERNAL_OPTIONS_LINES = (
    "logcollector.queue_size=220000\n"
    "analysisd.decode_event_queue_size=220000\n"
    "analysisd.archives_queue_size=32768\n"
)


@pytest.mark.parametrize(
    "current, expected",
    [
        pytest.param(None, DEFAULT_INTERNAL_OPTIONS_LINES, id="missing file"),
        pytest.param(
            "# comment\n# logcollector.queue_size=10",
            "# comment\n# logcollector.queue_size=10\n" + DEFAULT_INTERNAL_OPTIONS_LINES,
            id="commented out",
        ),
    ],
)
def test_sync_local_internal_options_adds_defaults(current: str | None, expected: str) -> None:
    """
    arrange: a local_internal_options.conf without the charm's default options.
    act: sync the local internal options twice.
    assert: the default options are appended once, keeping the existing content.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    if current is not None:
        container.push(wazuh.LOCAL_INTERNAL_OPTIONS_PATH, current, make_dirs=True)

    assert wazuh.sync_local_internal_options(container)
    assert not wazuh.sync_local_internal_options(container)

    assert container.pull(wazuh.LOCAL_INTERNAL_OPTIONS_PATH).read() == expected


def test_sync_local_internal_options_keeps_configured_values() -> None:
    """
    arrange: a local_internal_options.conf that already sets two of the charm's default options.
    act: sync the local internal options.
    assert: the configured values are kept and only the missing option is added.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    configured = "logcollector.queue_size = 5000\nanalysisd.archives_queue_size=20000\n"
    container.push(wazuh.LOCAL_INTERNAL_OPTIONS_PATH, configured, make_dirs=True)

    assert wazuh.sync_local_internal_options(container)

    assert container.pull(wazuh.LOCAL_INTERNAL_OPTIONS_PATH).read() == (
        configured + "analysisd.decode_event_queue_size=220000\n"
    )


def test_install_certificates() -> None:
    """
    arrange: do nothing.
    act: save some content as certificates.
    assert: the files have been saved with the provided content.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    wazuh.sync_certificates(
        container,
        path=wazuh.FILEBEAT_CERTIFICATES_PATH,
        private_key="private_key",
        public_key="public_key",
        root_ca="root_ca",
        user="root",
        group="root",
    )

    assert (
        container.pull(
            wazuh.FILEBEAT_CERTIFICATES_PATH / "certificate.key", encoding="utf-8"
        ).read()
        == "private_key"
    )
    assert (
        container.pull(
            wazuh.FILEBEAT_CERTIFICATES_PATH / "certificate.pem", encoding="utf-8"
        ).read()
        == "public_key"
    )
    assert (
        container.pull(wazuh.FILEBEAT_CERTIFICATES_PATH / "root-ca.pem", encoding="utf-8").read()
        == "root_ca"
    )


def test_configure_agent_password() -> None:
    """
    arrange: do nothing.
    act: save some content as agent password.
    assert: the files have been saved with the provided content.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    password = secrets.token_hex()
    wazuh.sync_agent_password(container, password=password)

    assert password == container.pull(wazuh.AGENT_PASSWORD_PATH, encoding="utf-8").read()


def test_sync_config_repo_when_branch_specified() -> None:
    """
    arrange: do nothing.
    act: configure git specifying a branch name.
    assert: the files have been saved with the appropriate content.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "config", "--get", "remote.origin.url"],
        result="",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "--abbrev-ref", "HEAD"],
        result="",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "describe", "--tags", "--exact-match"],
        result="",
    )
    harness.handle_exec(
        "wazuh-server", ["ssh-keyscan", "-t", "rsa", "git.server"], result="know_host"
    )
    harness.handle_exec("wazuh-server", ["rm", "-Rf", wazuh.REPOSITORY_PATH], result="")
    custom_config_repository = AnyUrl("git+ssh://user1@git.server/repo_name@main")
    harness.handle_exec(
        "wazuh-server",
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--branch",
            "main",
            "git+ssh://user1@git.server/repo_name",
            "/root/repository",
        ],
        result="",
    )
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    custom_config_ssh_key = "somekey"
    wazuh.sync_config_repo(container, custom_config_repository, custom_config_ssh_key)
    assert container.pull(wazuh.KNOWN_HOSTS_PATH, encoding="utf-8").read() == "know_host"
    assert container.pull(wazuh.RSA_PATH, encoding="utf-8").read() == "somekey\n"


def test_sync_config_repo_when_no_branch_specified(*_) -> None:
    """
    arrange: do nothing.
    act: configure git without specifying a branch name.
    assert: the files have been saved with the appropriate content.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "config", "--get", "remote.origin.url"],
        result="",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "--abbrev-ref", "HEAD"],
        result="",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "describe", "--tags", "--exact-match"],
        result="",
    )
    harness.handle_exec(
        "wazuh-server", ["ssh-keyscan", "-t", "rsa", "git.server"], result="know_host"
    )
    harness.handle_exec("wazuh-server", ["rm", "-Rf", wazuh.REPOSITORY_PATH], result="")
    custom_config_repository = AnyUrl("git+ssh://user1@git.server/repo_name")
    harness.handle_exec(
        "wazuh-server",
        [
            "git",
            "clone",
            "--depth",
            "1",
            "git+ssh://user1@git.server/repo_name",
            "/root/repository",
        ],
        result="",
    )
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    custom_config_ssh_key = "somekey"
    wazuh.sync_config_repo(container, custom_config_repository, custom_config_ssh_key)
    assert container.pull(wazuh.KNOWN_HOSTS_PATH, encoding="utf-8").read() == "know_host"
    assert container.pull(wazuh.RSA_PATH, encoding="utf-8").read() == "somekey\n"


def test_sync_config_repo_when_no_key_no_repository_specified() -> None:
    """
    arrange: do nothing.
    act: configure git without specifying a repository.
    assert: the files have been saved with the appropriate content.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "config", "--get", "remote.origin.url"],
        result="",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "--abbrev-ref", "HEAD"],
        result="",
    )
    harness.handle_exec("wazuh-server", ["rm", "-Rf", wazuh.REPOSITORY_PATH], result="")
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    wazuh.sync_config_repo(container, None, None)
    assert not container.exists(wazuh.KNOWN_HOSTS_PATH)
    assert not container.exists(wazuh.RSA_PATH)


@unittest.mock.patch.object(wazuh, "pull_config_repo")
def test_sync_config_repo_when_branch_up_to_date(
    wazuh_pull_config_repo_mock: unittest.mock.Mock,
) -> None:
    """
    arrange: do nothing.
    act: configure git with a repository and branch.
    assert: the repo branch is fetched even if already present
        (no guarantee local copy has the latest commits).
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "config", "--get", "remote.origin.url"],
        result="git+ssh://git@github.com/fake_repo/url.git",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "--abbrev-ref", "HEAD"],
        result="main",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "describe", "--tags", "--exact-match"],
        result="",
    )
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    wazuh.sync_config_repo(
        container,
        repository=AnyUrl("git+ssh://git@github.com/fake_repo/url.git@main"),
        repo_ssh_key=None,
    )
    assert wazuh_pull_config_repo_mock.called


@unittest.mock.patch.object(wazuh, "pull_config_repo")
def test_sync_config_repo_when_tag_and_head_up_to_date(
    wazuh_pull_config_repo_mock: unittest.mock.Mock,
) -> None:
    """
    arrange: repo url/tag are matching and so are HEAD and stored head.
    act: call sync_config_repo.
    assert: the repo is not fetched.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "config", "--get", "remote.origin.url"],
        result="git+ssh://git@github.com/fake_repo/url.git",
    )
    # if repo was checked out with --depth 1 --branch <tag>
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "--abbrev-ref", "HEAD"],
        result="HEAD",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "describe", "--tags", "--exact-match"],
        result="v5",
    )
    # current head
    harness.handle_exec(
        "wazuh-server", ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "HEAD"], result="abc123"
    )
    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")
    # write marker == HEAD
    container.push(
        wazuh.WAZUH_APPLIED_COMMIT_PATH,
        "abc123\n",
        encoding="utf-8",
        make_dirs=True,
    )
    updated: bool = wazuh.sync_config_repo(
        container,
        repository=AnyUrl("git+ssh://git@github.com/fake_repo/url.git@v5"),
        repo_ssh_key=None,
    )
    assert updated is False
    wazuh_pull_config_repo_mock.assert_not_called()


@unittest.mock.patch.object(wazuh, "save_applied_commit_marker")
def test_sync_wazuh_config_files_when_head_mismatch_triggers_save_applied_commit_marker(
    wazuh_save_applied_commit_marker: unittest.mock.Mock,
) -> None:
    """
    arrange: when wazuh tries to sync and heads are not matching, a resync is called.
    act: wazuh config files resync.
    assert: save_applied_commit_marker is called.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "config", "--get", "remote.origin.url"],
        result="git+ssh://git@github.com/fake_repo/url.git",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "describe", "--tags", "--exact-match"],
        result="v5",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "HEAD"],
        result="abc123",
    )

    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")

    # stored head differs
    container.push(
        wazuh.WAZUH_APPLIED_COMMIT_PATH,
        "deadbeef\n",
        encoding="utf-8",
        make_dirs=True,
    )

    mocked_proc = MagicMock()
    mocked_proc.wait_output.return_value = ("", "")
    mocked_stat = MagicMock()
    mocked_stat.wait_output.return_value = ("770", "")

    real_exec = container.exec
    with (
        patch.object(container, "exists", return_value=True),
        patch.object(
            container,
            "exec",
            side_effect=lambda cmd, *a, **kv: (
                mocked_proc
                if cmd[0] in ["chmod", "chown", "find", "rsync"]
                else mocked_stat
                if cmd[0] in ["stat"]
                else real_exec(cmd, *a, **kv)
            ),
        ),
    ):
        changed = wazuh.sync_wazuh_config_files(container)

    assert changed is True
    wazuh_save_applied_commit_marker.assert_called_once_with(ANY, wazuh.WAZUH_APPLIED_COMMIT_PATH)


@unittest.mock.patch.object(wazuh, "save_applied_commit_marker")
def test_sync_rsyslog_config_files_when_head_mismatch_triggers_save_applied_commit_marker(
    wazuh_save_applied_commit_marker: unittest.mock.Mock,
) -> None:
    """
    arrange: when rsyslog tries to sync and heads are not matching, a resync is called.
    act: rsyslog config files resync.
    assert: save_applied_commit_marker is called.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "config", "--get", "remote.origin.url"],
        result="git+ssh://git@github.com/fake_repo/url.git",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "describe", "--tags", "--exact-match"],
        result="v5",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "HEAD"],
        result="abc123",
    )

    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")

    # stored head differs
    container.push(
        wazuh.RSYSLOG_APPLIED_COMMIT_PATH,
        "deadbeef\n",
        encoding="utf-8",
        make_dirs=True,
    )

    changed = wazuh.sync_rsyslog_config_files(container)

    assert changed is True
    wazuh_save_applied_commit_marker.assert_called_once_with(
        ANY, wazuh.RSYSLOG_APPLIED_COMMIT_PATH
    )


@unittest.mock.patch.object(wazuh, "save_applied_commit_marker")
def test_sync_wazuh_config_files_when_head_match_not_trigger_save_applied_commit_marker(
    wazuh_save_applied_commit_marker: unittest.mock.Mock,
) -> None:
    """
    arrange: when wazuh tries to sync but heads are matching, there is no need on re-sync.
    act: wazuh config files do not resync.
    assert: save_applied_commit_marker is not called.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "config", "--get", "remote.origin.url"],
        result="git+ssh://git@github.com/fake_repo/url.git",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "describe", "--tags", "--exact-match"],
        result="v5",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "HEAD"],
        result="abc123",
    )

    harness.begin_with_initial_hooks()
    harness.set_can_connect("wazuh-server", True)
    container = harness.charm.unit.get_container("wazuh-server")

    # stored head differs
    container.push(
        wazuh.WAZUH_APPLIED_COMMIT_PATH,
        "abc123\n",
        encoding="utf-8",
        make_dirs=True,
    )

    changed = wazuh.sync_wazuh_config_files(container)

    assert changed is False
    wazuh_save_applied_commit_marker.assert_not_called()


@unittest.mock.patch.object(wazuh, "save_applied_commit_marker")
def test_sync_rsyslog_config_files_when_head_match_not_trigger_save_applied_commit_marker(
    wazuh_save_applied_commit_marker: unittest.mock.Mock,
) -> None:
    """
    arrange: when rsyslog tries to sync but heads are matching, there is no need on re-sync.
    act: rsyslog config files do not resync.
    assert: save_applied_commit_marker is not called.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "config", "--get", "remote.origin.url"],
        result="git+ssh://git@github.com/fake_repo/url.git",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "describe", "--tags", "--exact-match"],
        result="v5",
    )
    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "HEAD"],
        result="abc123",
    )

    harness.begin_with_initial_hooks()
    container = harness.charm.unit.get_container("wazuh-server")

    container.push(
        wazuh.RSYSLOG_APPLIED_COMMIT_PATH,
        "abc123\n",
        encoding="utf-8",
        make_dirs=True,
    )

    changed = wazuh.sync_rsyslog_config_files(container)

    assert changed is False
    wazuh_save_applied_commit_marker.assert_not_called()


def test_get_current_repo_commit() -> None:
    """
    arrange: get current repo returns the actual repo head.
    act: get the current repo head.
    assert: the current repo head matches the actual repo head.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)

    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "HEAD"],
        result="abc123",
    )

    harness.begin_with_initial_hooks()
    harness.set_can_connect("wazuh-server", True)
    container = harness.charm.unit.get_container("wazuh-server")

    container.make_dir(wazuh.REPOSITORY_PATH, make_parents=True)

    commit = wazuh.get_current_repo_commit(container)

    assert commit == "abc123"


def test_save_applied_commit_marker() -> None:
    """
    arrange: save applied commit marker.
    act: marker is placed at the specified path.
    assert: saved commit equals expected commit.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)

    harness.handle_exec(
        "wazuh-server",
        ["git", "-C", wazuh.REPOSITORY_PATH, "rev-parse", "HEAD"],
        result="abc123",
    )

    harness.begin_with_initial_hooks()
    harness.set_can_connect("wazuh-server", True)
    container = harness.charm.unit.get_container("wazuh-server")

    container.make_dir(wazuh.REPOSITORY_PATH, make_parents=True)

    wazuh.save_applied_commit_marker(container, wazuh.WAZUH_APPLIED_COMMIT_PATH)

    commit_saved = container.pull(wazuh.WAZUH_APPLIED_COMMIT_PATH, encoding="utf-8").read().strip()

    assert commit_saved == "abc123"


def test_get_version() -> None:
    """
    arrange: mock the system call to fetch the version.
    act: fetch the version.
    assert: the version is correctly parsed from the output.
    """
    harness = Harness(ops.CharmBase, meta=CHARM_METADATA)
    harness.begin_with_initial_hooks()
    harness.handle_exec(
        "wazuh-server",
        ["/var/ossec/bin/wazuh-control", "info"],
        result='WAZUH_VERSION="v4.14.11"\nWAZUH_REVISION="40921"\nWAZUH_TYPE="server"\n',
    )
    container = harness.charm.unit.get_container("wazuh-server")
    version = wazuh.get_version(container)
    assert version == "v4.14.11"


FILEBEAT_START_SCRIPT = Path(__file__).parents[2] / "rock" / "filebeat-start.sh"


def _run_filebeat_start(
    tmp_path: Path, registry: Path, logs_dir: Path
) -> subprocess.CompletedProcess[str]:
    """Run the Filebeat wrapper with a fake Filebeat binary that prints its arguments.

    Args:
        tmp_path: temporary directory.
        registry: Filebeat registry directory.
        logs_dir: directory whose device number is used.

    Returns:
        The completed process.
    """
    fake_filebeat = tmp_path / "filebeat"
    fake_filebeat.write_text('#!/bin/sh\necho "started $*"\n', encoding="utf-8")
    fake_filebeat.chmod(0o755)
    env = {
        **os.environ,
        "FILEBEAT_BIN": str(fake_filebeat),
        "FILEBEAT_LOGS_DIR": str(logs_dir),
        "FILEBEAT_REGISTRY_DIR": str(registry),
        "FILEBEAT_START_DELAY": "0",
    }
    return subprocess.run(  # nosec
        ["sh", str(FILEBEAT_START_SCRIPT), "--path.home", "/home"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )


def test_filebeat_start_rewrites_device_number(tmp_path: Path) -> None:
    """
    arrange: a Filebeat registry referencing a stale device number.
    act: run the Filebeat wrapper.
    assert: the device number is updated everywhere, the meta file is untouched and Filebeat
        is started with the given arguments.
    """
    registry = tmp_path / "registry"
    registry.mkdir()
    entry = (
        '{"k":"filebeat::logs::native::22-1826","v":{"id":"native::22-1826",'
        '"FileStateOS":{"inode":22,"device":1826},"offset":5}}'
    )
    (registry / "log.json").write_text(f'{{"op":"set","id":1}}\n{entry}\n', encoding="utf-8")
    (registry / "1.json").write_text(f"[{entry}]", encoding="utf-8")
    (registry / "meta.json").write_text('{"version":"1"}', encoding="utf-8")

    result = _run_filebeat_start(tmp_path, registry, tmp_path)

    device = tmp_path.stat().st_dev
    for name in ("log.json", "1.json"):
        content = (registry / name).read_text(encoding="utf-8")
        assert f"native::22-{device}" in content
        assert f'"device":{device}' in content
        assert "1826" not in content
    assert (registry / "meta.json").read_text(encoding="utf-8") == '{"version":"1"}'
    assert "started --path.home /home" in result.stdout


def test_filebeat_start_without_registry(tmp_path: Path) -> None:
    """
    arrange: no Filebeat registry and a missing logs directory.
    act: run the Filebeat wrapper.
    assert: Filebeat is still started.
    """
    result = _run_filebeat_start(tmp_path, tmp_path / "missing", tmp_path / "missing-logs")

    assert "started --path.home /home" in result.stdout


def test_filebeat_start_keeps_up_to_date_registry(tmp_path: Path) -> None:
    """
    arrange: a Filebeat registry already referencing the current device number.
    act: run the Filebeat wrapper.
    assert: the registry is not rewritten and Filebeat is started.
    """
    registry = tmp_path / "registry"
    registry.mkdir()
    device = tmp_path.stat().st_dev
    content = (
        f'{{"k":"filebeat::logs::native::22-{device}","v":{{"id":"native::22-{device}",'
        f'"FileStateOS":{{"inode":22,"device":{device}}},"offset":5}}}}\n'
    )
    log_file = registry / "log.json"
    log_file.write_text(content, encoding="utf-8")
    os.utime(log_file, ns=(0, 0))

    result = _run_filebeat_start(tmp_path, registry, tmp_path)

    assert log_file.read_text(encoding="utf-8") == content
    assert log_file.stat().st_mtime_ns == 0
    assert "updated device number" not in result.stderr
    assert "started --path.home /home" in result.stdout


def test_filebeat_start_defaults_match_filebeat_command() -> None:
    """
    arrange: read the Filebeat wrapper and the Filebeat command used by the charm.
    act: extract the default binary and registry paths of the wrapper.
    assert: they match the binary and data path of the Filebeat command.
    """
    script = FILEBEAT_START_SCRIPT.read_text(encoding="utf-8")
    data_path = wazuh.FILEBEAT_CMD[wazuh.FILEBEAT_CMD.index("--path.data") + 1]

    assert f'FILEBEAT_BIN="${{FILEBEAT_BIN:-{wazuh.FILEBEAT_CMD[0]}}}"' in script
    assert (
        f'FILEBEAT_REGISTRY_DIR="${{FILEBEAT_REGISTRY_DIR:-{data_path}/registry/filebeat}}"'
        in script
    )


def test_filebeat_start_is_installed_by_the_rock() -> None:
    """
    arrange: load the rockcraft definition.
    act: look up where the Filebeat wrapper is installed.
    assert: it is installed at the path used by the charm.
    """
    rockcraft = yaml.safe_load(
        (FILEBEAT_START_SCRIPT.parent / "rockcraft.yaml").read_text(encoding="utf-8")
    )
    part = rockcraft["parts"]["filebeat-wrapper"]

    assert "/" + part["organize"]["filebeat-start.sh"] == wazuh.FILEBEAT_START_CMD
    assert "/" + part["stage"][0] == wazuh.FILEBEAT_START_CMD


def test_initialize_ingest_files_runs_maintenance_as_rsyslog_user() -> None:
    """
    arrange: a container.
    act: initialize the ingest files.
    assert: the maintenance command runs as the user and group rsyslog writes the files as.
    """
    container = unittest.mock.MagicMock()

    wazuh.initialize_ingest_files(container)

    container.exec.assert_called_once()
    assert container.exec.call_args.args[0] == [wazuh.INGEST_MAINTENANCE_COMMAND]
    assert container.exec.call_args.kwargs["user"] == wazuh.RSYSLOG_USER
    assert container.exec.call_args.kwargs["group"] == wazuh.WAZUH_GROUP
    assert container.exec.call_args.kwargs["working_dir"] == "/"


def test_initialize_ingest_files_tolerates_failure() -> None:
    """
    arrange: a container where the maintenance command fails.
    act: initialize the ingest files.
    assert: no exception is raised.
    """
    container = unittest.mock.MagicMock()
    container.exec.return_value.wait_output.side_effect = ops.pebble.ExecError(
        [wazuh.INGEST_MAINTENANCE_COMMAND], 1, "", "boom"
    )

    wazuh.initialize_ingest_files(container)


def test_initialize_ingest_files_tolerates_pebble_api_error() -> None:
    """
    arrange: a container where Pebble refuses to run the maintenance command.
    act: initialize the ingest files.
    assert: no exception is raised, so the reconciliation is not interrupted.
    """
    container = unittest.mock.MagicMock()
    container.exec.side_effect = ops.pebble.APIError(
        {}, 500, "Internal Server Error", 'cannot call exec: home directory "/home/syslog"'
    )

    wazuh.initialize_ingest_files(container)
