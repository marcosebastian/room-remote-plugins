"""Read-only Room Remote provider for the Codex activity bridge."""

from base64 import b64decode, urlsafe_b64encode
from contextlib import closing
from hashlib import sha256
from hmac import compare_digest
from http.client import HTTPSConnection, HTTPException
from ipaddress import IPv6Address
import json
import re
import ssl
from time import time
from urllib.parse import urlsplit

from ogar.device_settings import reading
from ogar.provider_plugins import PluginConfigurationError, PluginField, ProviderPlugin


_SETUP_CODE = re.compile(r"Codex1\.([A-Za-z0-9_-]{1,1024})")
_SETUP_FIELDS = ("endpoint", "token", "fingerprint")
_HEX_256 = re.compile(r"[0-9a-fA-F]{64}")
_ORIGIN = re.compile(r"https://([a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(?::([0-9]{1,5}))?/?", re.IGNORECASE | re.ASCII)
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_MAX_RESPONSE = 512 * 1024
_BAD_SETUP_CODE = "Enter a valid Codex setup code from the bridge on your Mac."
_UNAVAILABLE = "The Codex bridge is unavailable. Check that it is running on your Mac."
_BAD_CERTIFICATE = "The Codex bridge certificate does not match. Copy a fresh setup code from your Mac."
_BAD_TOKEN = "The Codex bridge rejected the connection token. Copy a fresh setup code from your Mac."
_BAD_RESPONSE = "The Codex bridge did not return a usable chat list."
_CODEX_UNAVAILABLE = "The bridge cannot read Codex activity. Check that Codex is running on your Mac."
_STATES = {
    "running": "Running",
    "waitingForApproval": "Waiting for approval",
    "waitingForInput": "Needs your input",
}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _decode_setup_code(code):
    match = _SETUP_CODE.fullmatch(code)
    if not match:
        raise PluginConfigurationError(_BAD_SETUP_CODE)
    encoded = match[1].encode("ascii")
    try:
        decoded = b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        if urlsafe_b64encode(decoded).rstrip(b"=") != encoded:
            raise ValueError
        fields = json.loads(decoded.decode("utf-8"), object_pairs_hook=_unique_object)
        if (not isinstance(fields, dict) or fields.keys() != set(_SETUP_FIELDS)
                or not all(isinstance(value, str) for value in fields.values())):
            raise ValueError
        token, fingerprint = fields["token"], fields["fingerprint"]
        if not _HEX_256.fullmatch(token) or not _HEX_256.fullmatch(fingerprint):
            raise ValueError
        origin = _ORIGIN.fullmatch(fields["endpoint"])
        if not origin:
            raise ValueError
        host = origin[1].lower()
        port = int(origin[2]) if origin[2] is not None else None
        if port is not None and not 1 <= port <= 65535:
            raise ValueError
        if host.startswith("["):
            host = f"[{IPv6Address(host[1:-1])}]"
        elif len(host) > 253 or not all(_HOST_LABEL.fullmatch(part) for part in host.removesuffix(".").split(".")):
            raise ValueError
        endpoint = f"https://{host}" + (f":{port}" if port is not None else "")
    except (ValueError, RecursionError):
        raise PluginConfigurationError(_BAD_SETUP_CODE) from None
    return {"endpoint": endpoint, "token": token, "fingerprint": fingerprint.lower()}


def _normalize_setup_code(fields):
    _decode_setup_code(fields["setupCode"])
    return fields


class CodexPlugin(ProviderPlugin):
    def configuration(self, values):
        # Setup codes use a fixed alphabet. Strip paste formatting before the
        # shared validation, which otherwise preserves secret-field whitespace.
        if isinstance(values, dict) and isinstance(code := values.get("setupCode"), str) and len(code) <= 4096:
            values = {**values, "setupCode": code.strip()}
        return super().configuration(values)


def _display_title(value):
    title = " ".join(value.split())
    title = "".join(character for character in title
                    if character.isprintable() or character in ("\u200c", "\u200d")).strip()
    if len(title) > 180:
        title = title[:179].rstrip() + "…"
    return title or "Untitled chat"


def _chat_list(payload):
    chats = payload.get("chats") if isinstance(payload, dict) else None
    if not isinstance(chats, list):
        raise PluginConfigurationError(_BAD_RESPONSE)
    result = []
    for chat in chats:
        if not isinstance(chat, dict):
            raise PluginConfigurationError(_BAD_RESPONSE)
        title, state = chat.get("title"), chat.get("state")
        if not isinstance(title, str) or not isinstance(state, str) or state not in _STATES:
            raise PluginConfigurationError(_BAD_RESPONSE)
        result.append((_display_title(title), state, chat.get("startedAt")))
    return sorted(result, key=lambda chat: chat[1] == "running")


def _activity(chats):
    if not chats:
        return "No active chats"
    running = sum(state == "running" for _, state, _ in chats)
    attention = len(chats) - running
    counts = []
    if running:
        counts.append(f"{running} running")
    if attention:
        counts.append("1 needs attention" if attention == 1 else f"{attention} need attention")
    return " · ".join(counts)


def _chat_label(state, started_at, now):
    label = _STATES[state]
    if state != "running" or type(started_at) not in (int, float) or not 0 < started_at <= now:
        return label
    total_minutes = int(now - started_at) // 60
    if total_minutes == 0:
        return f"{label} · <1m"
    hours, minutes = divmod(total_minutes, 60)
    if not hours:
        return f"{label} · {minutes}m"
    duration = f"{hours}h {minutes}m" if minutes else f"{hours}h"
    return f"{label} · {duration}"


def _device(chats=(), *, status=None, reachable=True):
    summary = _activity(chats) if status is None else status
    now = time()
    return {
        "id": "codex:chats",
        "name": "Codex Chats",
        "kind": "sensor",
        "brand": "Codex",
        "isReachable": reachable,
        "state": summary,
        "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
        "readings": [
            reading("status", "Activity", summary),
            *(reading(f"chat{index}", _chat_label(state, started_at, now), title)
              for index, (title, state, started_at) in enumerate(chats, 1)),
        ],
    }


class CodexChats:
    def __init__(self, config):
        if "setupCode" in config:
            config = _decode_setup_code(config["setupCode"])
        self.endpoint = urlsplit(config["endpoint"])
        self.token = config["token"]
        self.fingerprint = config["fingerprint"]
        self.discovery_warning = None

    def configuration_for_storage(self):
        return {"endpoint": self.endpoint.geturl(), "token": self.token, "fingerprint": self.fingerprint}

    def validate_connection(self):
        self._chats()
        return 1

    def initial_devices(self):
        return [_device(status="Connecting", reachable=None)]

    def discover(self):
        try:
            chats = self._chats()
        except PluginConfigurationError as error:
            self.discovery_warning = str(error)
            return [_device(status="Activity unavailable", reachable=False)]
        self.discovery_warning = None
        return [_device(chats)]

    def _chats(self):
        # The local bridge uses a self-signed certificate. Authenticate the actual
        # TLS peer with the setup fingerprint before sending any HTTP headers.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with closing(HTTPSConnection(self.endpoint.hostname, self.endpoint.port, timeout=4,
                                         context=context)) as connection:
                connection.connect()
                certificate = connection.sock.getpeercert(binary_form=True)
                if not certificate or not compare_digest(sha256(certificate).hexdigest(), self.fingerprint):
                    raise PluginConfigurationError(_BAD_CERTIFICATE)
                connection.request("GET", "/v1/chats", headers={
                    "Accept": "application/json",
                    "Authorization": f"Bearer {self.token}",
                    "Connection": "close",
                })
                with connection.getresponse() as response:
                    if response.status in (401, 403):
                        raise PluginConfigurationError(_BAD_TOKEN)
                    if response.status == 503:
                        raise PluginConfigurationError(_CODEX_UNAVAILABLE)
                    if response.status != 200:
                        raise PluginConfigurationError(_BAD_RESPONSE)
                    body = response.read(_MAX_RESPONSE + 1)
        except (OSError, HTTPException):
            raise PluginConfigurationError(_UNAVAILABLE) from None
        if len(body) > _MAX_RESPONSE:
            raise PluginConfigurationError(_BAD_RESPONSE)
        try:
            payload = json.loads(body.decode("utf-8"))
        except (ValueError, RecursionError):
            raise PluginConfigurationError(_BAD_RESPONSE) from None
        return _chat_list(payload)


ROOM_REMOTE_PLUGIN = CodexPlugin(
    id="codex",
    name="Codex",
    category="Productivity",
    connection="lan",
    fields=(PluginField("setupCode", "Codex setup code", "secret",
                        hint="Copy the setup code from the Room Remote Codex bridge on your Mac."),),
    factory=CodexChats,
    normalize=_normalize_setup_code,
    description="See running Codex chats, elapsed time, and chats waiting for your input on a connected Mac.",
    storage_fields=_SETUP_FIELDS,
)
