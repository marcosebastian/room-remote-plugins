"""Read chat metadata from the Codex desktop account on this Mac."""

from __future__ import annotations

import fcntl
import os
import re
import sqlite3
import stat
import subprocess
import time
from contextlib import closing
from pathlib import Path


# Codex CLI 0.171 uses these local stores. They are private to Codex. Check
# the schema on read so a future incompatible layout reports unavailable.
CHAT_QUERY = """
    SELECT thread.id,
           COALESCE(NULLIF(TRIM(thread.name), ''), NULLIF(TRIM(thread.title), ''),
                    'Untitled chat'),
           active_turn.started_at
      FROM threads AS thread
      JOIN history.thread_turns AS active_turn
        ON active_turn.thread_id = thread.id
       AND active_turn.rollout_ordinal = (SELECT turn.rollout_ordinal
                                            FROM history.thread_turns AS turn
                                           WHERE turn.thread_id = thread.id
                                           ORDER BY turn.rollout_ordinal DESC
                                           LIMIT 1)
     WHERE thread.archived = 0
       AND thread.attached_thread_parent_id IS NULL
       AND thread.source IN ('cli', 'vscode', '{"custom":"atlas"}', '{"custom":"chatgpt"}')
       AND thread.preview <> ''
       AND active_turn.status = 'inProgress'
     ORDER BY thread.recency_at_ms DESC, thread.id DESC
"""
THREAD_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def _database_uri(codex_home: Path, name: str) -> str:
    databases = []
    for candidate in codex_home.glob(f"{name}_*.sqlite"):
        version = candidate.stem.removeprefix(f"{name}_")
        if version.isascii() and version.isdecimal() and candidate.is_file():
            databases.append((int(version), candidate))
    if not databases:
        raise RuntimeError("Codex chat data is unavailable on this Mac.")
    return max(databases)[1].absolute().as_uri() + "?mode=ro"


def _has_writer(lock_directory: Path, thread_id: str) -> bool:
    # A turn can remain inProgress on disk when Codex exits unexpectedly. Codex
    # keeps an exclusive advisory lock on active and idle loaded chats. Probe
    # only in-progress chats, without creating files or holding a lock open.
    if not THREAD_ID.fullmatch(thread_id):
        return False
    path = lock_directory / f"{thread_id}.lock"
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise RuntimeError("Codex chat activity is unavailable on this Mac.")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False
    finally:
        os.close(descriptor)


def _writer_process_starts(lock_directory: Path, thread_ids: set[str]) -> dict[str, int]:
    # A resumed idle thread can acquire a new writer without updating an old
    # inProgress row. A running turn must have started after its writer process.
    listing = subprocess.run(
        ["/usr/sbin/lsof", "-w", "-a", "-c", "codex", "-F0pcn", "+d", str(lock_directory)],
        capture_output=True,
        timeout=2,
    )
    if listing.returncode not in (0, 1) or listing.stderr:
        raise RuntimeError("Codex chat activity is unavailable on this Mac.")
    candidate_paths = {os.fsencode(lock_directory / f"{thread_id}.lock"): thread_id for thread_id in thread_ids}
    pids = {}
    pid = None
    is_codex = False
    for field in listing.stdout.split(b"\0"):
        field = field.lstrip(b"\n")
        if field.startswith(b"p"):
            pid = field[1:].decode("ascii")
            is_codex = False
        elif field.startswith(b"c"):
            is_codex = field == b"ccodex"
        elif field.startswith(b"n") and is_codex and pid and pid.isdecimal():
            if thread_id := candidate_paths.get(field[1:]):
                pids[thread_id] = pid

    if not pids:
        return {}
    now = int(time.time())
    processes = subprocess.run(
        ["/bin/ps", "-p", ",".join(sorted(set(pids.values()))), "-o", "pid=", "-o", "etime="],
        capture_output=True,
        text=True,
        timeout=2,
    )
    if processes.returncode not in (0, 1) or processes.stderr:
        raise RuntimeError("Codex chat activity is unavailable on this Mac.")
    started = {}
    for line in processes.stdout.splitlines():
        pid, age = line.split()
        days, _, clock = age.rpartition("-")
        units = (1, 60, 3600)
        elapsed = sum(unit * int(part) for unit, part in zip(units, reversed(clock.split(":"))))
        started[pid] = now - int(days or "0") * 86400 - elapsed
    return {thread_id: started[pid] for thread_id, pid in pids.items() if pid in started}


def list_chats(codex_home: Path) -> list[dict[str, str | int]]:
    """Return active chat titles and turn start times without reading their messages."""
    try:
        state = _database_uri(codex_home, "state")
        history = _database_uri(codex_home, "thread_history")
        with closing(sqlite3.connect(state, uri=True, timeout=1)) as connection:
            connection.execute("ATTACH DATABASE ? AS history", (history,))
            rows = connection.execute(CHAT_QUERY).fetchall()
        if not rows:
            return []

        lock_directory = (codex_home / "thread-writer-locks").resolve()
        if not lock_directory.is_dir():
            raise RuntimeError("Codex chat activity is unavailable on this Mac.")
        writer_starts = _writer_process_starts(lock_directory, {thread_id for thread_id, _, _ in rows})
        return [
            {"title": title, "state": "running", "startedAt": turn_start}
            for thread_id, title, turn_start in rows
            if turn_start is not None
            and thread_id in writer_starts
            and turn_start >= writer_starts[thread_id] - 1
            and _has_writer(lock_directory, thread_id)
        ]
    except (sqlite3.Error, OSError, subprocess.TimeoutExpired, ValueError) as error:
        raise RuntimeError("Codex chat activity is unavailable on this Mac.") from error
