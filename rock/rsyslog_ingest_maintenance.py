#!/usr/bin/env python3
# Copyright 2026 Canonical Ltd.
# See LICENSE file for licensing details.

"""Pre-create and clean up the hourly rsyslog ingest files read by wazuh-logcollector.

This program performs a single maintenance pass and exits. It is run periodically by a
Pebble exec check defined by the charm, as the user and group rsyslog writes the files as.

wazuh-logcollector reads newly discovered files from their end, so each hour's file is
created empty in advance. Files from finished hours are deleted once fully read, and the
oldest ones even if unread while the ingest files use more than MAX_USAGE of the volume.
"""

import datetime
import json
import shutil
import sys
import syslog
from pathlib import Path

DIRECTORY = Path("/var/log/collectors/rsyslog")
STATUS_FILE = Path("/var/ossec/queue/logcollector/file_status.json")
LEGACY_FILE_NAME = "rsyslog.log"  # written by previous charm revisions
GRACE = datetime.timedelta(minutes=5)
HOUR = datetime.timedelta(hours=1)
MAX_USAGE = 0.8


def path_for(hour: datetime.datetime) -> Path:
    """Get the ingest file for an hour, as named by the rsyslog dynaFile template."""
    return DIRECTORY / f"rsyslog-{hour:%Y-%m-%d-%H}.log"


def read_offsets() -> dict[str, int]:
    """Get the position up to which wazuh-logcollector has read each file."""
    try:
        files = json.loads(STATUS_FILE.read_text(encoding="utf-8"))["files"]
        return {entry["path"]: int(entry["offset"]) for entry in files}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def volume_size() -> int:
    """Get the size of the volume holding the ingest files."""
    return shutil.disk_usage(DIRECTORY).total


def _size(path: Path) -> int:
    """Get the size of a regular file, or 0 if it is not one or has just been deleted."""
    try:
        return path.stat().st_size if path.is_file() else 0
    except FileNotFoundError:
        return 0


def run_once(now: datetime.datetime) -> None:
    """Clean up finished files and pre-create the current and next hour's files."""
    offsets = read_offsets()
    # Names sort chronologically: files up to the last hour that ended before the grace period
    last_finished = path_for(now - GRACE - HOUR).name
    finished = [p for p in sorted(DIRECTORY.glob("rsyslog-*.log")) if p.name <= last_finished]
    for path in list(finished):
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            finished.remove(path)
            continue
        if size == 0 or offsets.get(str(path), -1) >= size:
            path.unlink()
            finished.remove(path)
            syslog.syslog(syslog.LOG_INFO, f"Deleted {path} ({size} bytes, fully read)")

    # Count the files rather than the volume usage: deleted files still open by rsyslog or
    # wazuh-logcollector only free their space once closed
    used = sum(_size(p) for p in DIRECTORY.iterdir())
    legacy = DIRECTORY / LEGACY_FILE_NAME
    if legacy.exists() and legacy.stat().st_mtime < (now - HOUR).timestamp():
        finished.insert(0, legacy)
    limit = MAX_USAGE * volume_size()
    while used > limit and finished:
        path = finished.pop(0)
        size = _size(path)
        path.unlink(missing_ok=True)
        used -= size
        unread = max(size - offsets.get(str(path), 0), 0)
        syslog.syslog(
            syslog.LOG_WARNING,
            f"Ingest files over {MAX_USAGE:.0%} of the volume: "
            f"deleted {path} ({size} bytes, {unread} not read by Wazuh)",
        )

    # Done last so that a full volume does not prevent the cleanup above from freeing space
    hour = now.replace(minute=0, second=0, microsecond=0)
    for path in (path_for(hour), path_for(hour + HOUR)):
        path.touch(mode=0o640)


def main() -> int:
    """Run a single maintenance pass.

    Returns:
        The exit code: 0 on success, 1 if the pass failed.
    """
    syslog.openlog("rsyslog-ingest-maintenance", syslog.LOG_PID)
    try:
        run_once(datetime.datetime.now())  # local time, as rsyslog
    except OSError as exc:
        message = f"Maintenance pass failed: {exc}"
        syslog.syslog(syslog.LOG_ERR, message)
        print(message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
