"""Query live chat status on an explicitly selected Codex App Server socket."""

import asyncio
import json
import os
import stat
from pathlib import Path


UNAVAILABLE = "Codex App Server activity is unavailable. Check that the selected socket is running."
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_PAGES = 20
PAGE_SIZE = 100


class _RequestError(RuntimeError):
    def __init__(self):
        super().__init__(UNAVAILABLE)


class _AppServer:
    def __init__(self, connection):
        self.connection = connection
        self.request_id = 0

    async def send(self, message):
        await self.connection.send(json.dumps(message))

    async def request(self, method, params=None):
        self.request_id += 1
        message = {"id": self.request_id, "method": method}
        if params is not None:
            message["params"] = params
        await self.send(message)
        while True:
            frame = await self.connection.recv()
            if not isinstance(frame, str):
                raise RuntimeError(UNAVAILABLE)
            response = json.loads(frame)
            if not isinstance(response, dict):
                raise RuntimeError(UNAVAILABLE)
            # App-server can send notifications and server-initiated requests.
            # A read-only connection never handles them or replies to approvals.
            if "method" in response or response.get("id") != self.request_id:
                continue
            if "error" in response:
                raise _RequestError()
            result = response.get("result")
            if isinstance(result, dict):
                return result
            raise RuntimeError(UNAVAILABLE)

    async def pages(self, method, params):
        cursor = None
        seen = set()
        for _ in range(MAX_PAGES):
            query = params if cursor is None else {**params, "cursor": cursor}
            result = await self.request(method, query)
            data = result.get("data")
            if not isinstance(data, list):
                raise RuntimeError(UNAVAILABLE)
            yield data
            cursor = result.get("nextCursor")
            if cursor is None:
                return
            if not isinstance(cursor, str) or not 0 < len(cursor) <= 4096 or cursor in seen:
                raise RuntimeError(UNAVAILABLE)
            seen.add(cursor)
        raise RuntimeError(UNAVAILABLE)


def _chat_state(thread):
    status = thread.get("status")
    if not isinstance(status, dict) or status.get("type") != "active":
        return None
    flags = status.get("activeFlags", [])
    if not isinstance(flags, list):
        raise RuntimeError(UNAVAILABLE)
    if "waitingOnApproval" in flags:
        return "waitingForApproval"
    if "waitingOnUserInput" in flags:
        return "waitingForInput"
    return "running"


async def _start_time(server, thread_id):
    try:
        turns = await server.request("thread/turns/list", {
            "threadId": thread_id, "limit": 1, "sortDirection": "desc", "itemsView": "notLoaded",
        })
    except _RequestError:
        # A turn still being persisted, or history without paginated metadata,
        # can omit a start timestamp while the live thread status is available.
        return None
    data = turns.get("data")
    if data and isinstance(data, list) and isinstance(data[0], dict) and data[0].get("status") == "inProgress":
        started_at = data[0].get("startedAt")
        if type(started_at) is int and started_at > 0:
            return started_at
    return None


async def _read_chats(server):
    await server.request("initialize", {
        "clientInfo": {"name": "room_remote", "title": "Room Remote", "version": "1.0.0"},
    })
    await server.send({"method": "initialized"})
    chats = {}
    async for loaded in server.pages("thread/loaded/list", {"limit": PAGE_SIZE}):
        if not all(isinstance(thread_id, str) and 0 < len(thread_id) <= 256 for thread_id in loaded):
            raise RuntimeError(UNAVAILABLE)
        ids = set(loaded)
        if not ids:
            continue
        filters = {
            "archived": False,
            "sourceKinds": ["cli", "vscode", "appServer"],
            "modelProviders": [],
            "sortKey": "recency_at",
            "limit": PAGE_SIZE,
            "includedThreadIds": sorted(ids),
            "useStateDbOnly": True,
        }
        async for threads in server.pages("thread/list", filters):
            for thread in threads:
                if not isinstance(thread, dict):
                    raise RuntimeError(UNAVAILABLE)
                thread_id = thread.get("id")
                if (
                    not isinstance(thread_id, str)
                    or thread_id not in ids
                    or thread_id in chats
                    or thread.get("parentThreadId")
                    or thread.get("attachedToThreadId")
                ):
                    continue
                state = _chat_state(thread)
                if state is None:
                    continue
                name = thread.get("name")
                title = name.strip() if isinstance(name, str) else ""
                chat = {"title": title or "Untitled chat", "state": state}
                started_at = await _start_time(server, thread_id)
                if started_at is not None:
                    chat["startedAt"] = started_at
                recency = thread.get("recencyAt", thread.get("updatedAt"))
                chats[thread_id] = (recency if type(recency) is int else 0, chat)
    return [chat for _, chat in sorted(chats.values(), key=lambda item: item[0], reverse=True)]


async def _list_chats(socket_path, unix_connect):
    # Codex App Server speaks WebSocket on its Unix control socket. Its CLI
    # proxy merely forwards these bytes, so a direct connection is enough.
    async with unix_connect(
        str(socket_path), proxy=None, compression=None, max_size=MAX_RESPONSE_BYTES,
        max_queue=4, open_timeout=2, close_timeout=0.25, ping_interval=None,
    ) as connection:
        return await _read_chats(_AppServer(connection))


def list_chats(socket_path: Path) -> list[dict]:
    """Return active chat titles, elapsed-time metadata, and live waiting states."""
    try:
        from websockets import __version__
        from websockets.asyncio.client import unix_connect
        from websockets.exceptions import WebSocketException
    except ImportError as error:
        raise RuntimeError("Codex App Server socket mode requires Python websockets 15.") from error
    if not __version__.startswith("15."):
        raise RuntimeError("Codex App Server socket mode requires Python websockets 15.")
    try:
        path = socket_path.expanduser().resolve(strict=True)
        info = path.stat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            raise RuntimeError(UNAVAILABLE)
        return asyncio.run(asyncio.wait_for(_list_chats(path, unix_connect), timeout=4))
    except (OSError, ValueError, asyncio.TimeoutError, WebSocketException) as error:
        raise RuntimeError(UNAVAILABLE) from error
