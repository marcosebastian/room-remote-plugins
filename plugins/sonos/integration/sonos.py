"""Sonos Control API v1 logical speakers, player volume and group transport."""

from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from hashlib import sha256
from http.client import HTTPException
import json
import re
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .device_settings import number, reading
from .plugin_alerts import PluginAuthorizationRejected


ORIGIN = "https://api.ws.sonos.com/control/api/v1"
_IDENTIFIER = re.compile(r"[A-Za-z0-9_.:@-]{1,180}")
_SECRET = re.compile(r"[!-~]{1,4096}")
_LIMIT = 2_000_000
_VOLUME_REFRESH_INTERVAL = 10
_VOLUME_REFRESH_WINDOW = 86_400
# Leave most of the account's Sonos quota available for discovery and commands.
_VOLUME_REFRESH_BUDGET = 600
_RECONNECT = "Reconnect Sonos in Room Remote Client to renew access."
_PLAYBACK_STATES = {"PLAYBACK_STATE_IDLE": "Idle", "PLAYBACK_STATE_BUFFERING": "Buffering",
                    "PLAYBACK_STATE_PAUSED": "Paused", "PLAYBACK_STATE_PLAYING": "Playing"}
_TRANSPORT = {"play": "play", "pause": "pause", "previous": "skipToPreviousTrack", "next": "skipToNextTrack"}


class SonosError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _AuthorizationRejected(SonosError, PluginAuthorizationRejected):
    pass


class _RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, target):
        return None


@dataclass(frozen=True)
class _Player:
    identifier: str
    household: str
    name: str
    model: str


@dataclass(frozen=True)
class _Group:
    identifier: str
    name: str | None
    state: str | None


class SonosProvider:
    def __init__(self, credential=None, api_key=None):
        self._credential = credential
        record = getattr(credential, "record", {})
        self._api_key = api_key or (record.get("clientID") if isinstance(record, dict) else None)
        self._players = {}
        self._groups = {}
        self._volumes = {}
        self._playback = {}
        self._volume_read_at = {}
        self._volume_refreshes = deque()
        self._volume_retry_after = 0.0
        self._update_after = 0.0
        self.discovery_warning = None

    def validate_cloud(self):
        if not self._credential or not self._api_key:
            raise SonosError("Connect Sonos with browser sign-in using the integration’s API key and secret.")
        return len(self.discover())

    def discover(self):
        if not self._credential:
            return []
        if monotonic() >= self._update_after:
            self._discover(self._access_token())
            self._update_after = monotonic() + 20
        return [self._row(identifier, player) for identifier, player in self._players.items()]

    def _discover(self, token):
        visible = self._request("GET", ("households",), token)
        if not isinstance(visible.get("households"), list):
            raise SonosError("Sonos returned an invalid household list.")
        household_ids = list(dict.fromkeys(
            record["id"] for record in _objects(visible.get("households")) if _identifier(record.get("id"))
        ))
        players, groups = {}, {}
        missing = False
        with ThreadPoolExecutor(max_workers=8) as pool:
            inventories = pool.map(lambda identifier: self._optional(("households", identifier, "groups"), token), household_ids)
            for household, payload in zip(household_ids, inventories):
                if payload is None:
                    missing = True
                    continue
                memberships = _player_groups(payload)
                for record in _objects(payload.get("players")):
                    player = _logical_player(record, household)
                    if player is None:
                        continue
                    identifier = _stable_id(player.identifier)
                    if identifier not in players:
                        players[identifier] = player
                        if player.identifier in memberships:
                            groups[player.identifier] = memberships[player.identifier]
            if not players and missing:
                raise SonosError("Sonos could not read the speakers in your households.")
            group_ids = list(dict.fromkeys(groups[player.identifier].identifier for player in players.values()
                                           if player.identifier in groups))
            volumes = dict(zip(players, pool.map(
                lambda player: self._optional(("players", player.identifier, "playerVolume"), token), players.values(),
            )))
            self._volume_read_at = dict.fromkeys(players, monotonic())
            playback = dict(zip(group_ids, pool.map(
                lambda identifier: self._optional(("groups", identifier, "playback"), token), group_ids,
            )))
        self._players, self._groups, self._volumes, self._playback = players, groups, volumes, playback
        self.discovery_warning = "Some Sonos speakers or controls are temporarily unavailable." if (
            missing or any(value is None for value in (*volumes.values(), *playback.values()))
        ) else None

    def refresh_volumes(self, identifiers):
        now = monotonic()
        if now < self._volume_retry_after:
            return []
        while self._volume_refreshes and now - self._volume_refreshes[0] >= _VOLUME_REFRESH_WINDOW:
            self._volume_refreshes.popleft()
        remaining = _VOLUME_REFRESH_BUDGET - len(self._volume_refreshes)
        if remaining <= 0:
            return []
        due = [(identifier, self._players[identifier]) for identifier in dict.fromkeys(identifiers)
               if identifier in self._players and now - self._volume_read_at.get(identifier, -float("inf"))
               >= _VOLUME_REFRESH_INTERVAL][:remaining]
        if not due:
            return []
        try:
            token = self._access_token()
        except SonosError:
            self._volume_retry_after = now + 60
            return []

        def read(player):
            try:
                return self._request("GET", ("players", player.identifier, "playerVolume"), token)
            except SonosError as error:
                return error

        self._volume_refreshes.extend([now] * len(due))
        rows = []
        with ThreadPoolExecutor(max_workers=8) as pool:
            for (identifier, player), result in zip(due, pool.map(read, (player for _, player in due))):
                self._volume_read_at[identifier] = monotonic()
                if isinstance(result, SonosError):
                    if result.status in (401, 403, 429):
                        self._volume_retry_after = monotonic() + 60
                    continue
                if _volume(result.get("volume")) is None or _boolean(result.get("fixed")) is None:
                    continue
                self._volumes[identifier] = result
                rows.append(self._row(identifier, player))
        return rows

    def set_setting(self, device, setting, value):
        identifier = device.get("id")
        player = self._players.get(identifier)
        if player is None:
            raise SonosError("This Sonos speaker is unavailable. Refresh devices and try again.")
        token = self._access_token()
        if setting in {"volume", "muted"}:
            self._volume_change(identifier, player, setting, value, token)
        elif setting in _TRANSPORT and value is None:
            self._transport_action(player, setting, token)
        else:
            raise SonosError("Choose an available Sonos volume or playback control.")
        return self._row(identifier, player)

    def _volume_change(self, identifier, player, setting, value, token):
        if setting == "volume":
            checked = _volume(value)
            if checked is None:
                raise SonosError("Choose a Sonos volume between 0 and 100.")
            value = checked
        elif type(value) is not bool:
            raise SonosError("Choose mute or unmute for this Sonos speaker.")
        path = ("players", player.identifier, "playerVolume")
        current = self._request("GET", path, token)
        self._volumes[identifier] = current
        self._volume_read_at[identifier] = monotonic()
        if setting == "volume" and (_boolean(current.get("fixed")) is not False or _volume(current.get("volume")) is None):
            raise SonosError("Volume is fixed or unavailable on this Sonos speaker.")
        if setting == "muted" and _boolean(current.get("muted")) is None:
            raise SonosError("Mute is unavailable on this Sonos speaker.")
        previous = _volume(current.get("volume")) if setting == "volume" else _boolean(current.get("muted"))
        if previous == value:
            return
        command = path + ("mute",) if setting == "muted" else path
        self._request("POST", command, token, {setting: value})
        after = self._optional(path, token)
        self._volumes[identifier] = after if after is not None else {**current, setting: value}
        self._volume_read_at[identifier] = monotonic()

    def _transport_action(self, player, setting, token):
        # Groups are ephemeral. Resolve the selected speaker’s current membership before every write.
        groups = self._request("GET", ("households", player.household, "groups"), token)
        memberships = _player_groups(groups)
        for known in self._players.values():
            if known.household == player.household:
                if known.identifier in memberships:
                    self._groups[known.identifier] = memberships[known.identifier]
                else:
                    self._groups.pop(known.identifier, None)
        group = self._groups.get(player.identifier)
        if group is None:
            raise SonosError("This Sonos speaker has no current playback group.")
        path = ("groups", group.identifier, "playback")
        current = self._request("GET", path, token)
        self._playback[group.identifier] = current
        if setting not in _transport_settings(current):
            raise SonosError("This action is unavailable for the Sonos group’s current playback.")
        self._request("POST", path + (_TRANSPORT[setting],), token)
        after = self._optional(path, token)
        if after is not None:
            self._playback[group.identifier] = after

    def _row(self, identifier, player):
        current = self._volumes.get(identifier)
        reachable = current is not None
        current = current or {}
        level = _volume(current.get("volume"))
        muted = _boolean(current.get("muted"))
        group = self._groups.get(player.identifier)
        playback = self._playback.get(group.identifier) if group is not None else None
        state = _state_label((playback or {}).get("playbackState")) or (group.state if group else None)
        controls = []
        if level is not None and _boolean(current.get("fixed")) is False:
            controls.append(number("volume", "Volume", 0, 100, level, unit="%"))
        if muted is not None:
            controls.append({"id": "muted", "label": "Mute", "kind": "toggle", "value": muted})
        if reachable:
            controls += [{"id": identifier, "label": name, "kind": "action"}
                         for identifier, name in _transport_settings(playback).items()]
        metrics = [reading("volume", "Volume", level, "%"), reading("muted", "Muted", muted),
                   reading("group", "Playback group", group.name if group else None)]
        return {"id": identifier, "name": player.name, "model": player.model, "kind": "speaker",
                "isReachable": reachable, "state": state if reachable else "Unavailable",
                "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
                "readings": [metric for metric in metrics if metric], "settings": controls}

    def _access_token(self):
        try:
            token = self._credential() if callable(self._credential) else self._credential
        except PluginAuthorizationRejected:
            raise _AuthorizationRejected(_RECONNECT) from None
        except Exception:
            raise SonosError(_RECONNECT) from None
        if not isinstance(token, str) or not _SECRET.fullmatch(token):
            raise SonosError(_RECONNECT)
        if not isinstance(self._api_key, str) or not _SECRET.fullmatch(self._api_key):
            raise SonosError("The Sonos integration’s API key is missing. Reconnect Sonos in Room Remote Client.")
        return token

    def _optional(self, path, token):
        try:
            return self._request("GET", path, token)
        except SonosError as error:
            if error.status in (401, 403):
                raise
            return None

    def _request(self, method, parts, token, value=None):
        path = "/".join(quote(part, safe="") for part in parts)
        payload = json.dumps(value, separators=(",", ":")).encode() if value is not None else None
        headers = {"Authorization": f"Bearer {token}", "X-Sonos-Api-Key": self._api_key,
                   "User-Agent": "Hacalon/1", "Accept": "application/json"}
        if method == "POST":
            headers["Content-Type"] = "application/json"
            if payload is None:
                payload = b""
        request = Request(f"{ORIGIN}/{path}", method=method, headers=headers, data=payload)
        try:
            with build_opener(_RejectRedirects()).open(request, timeout=7) as response:
                data = response.read(_LIMIT + 1)
        except HTTPError as error:
            code = error.code
            error.close()
            if code == 401:
                raise _AuthorizationRejected(_RECONNECT, code) from None
            if code == 403:
                raise SonosError(_RECONNECT, code) from None
            if code == 429:
                raise SonosError("Sonos is limiting requests. Try again shortly.", code) from None
            raise SonosError("Sonos could not complete this request.", code) from None
        except (OSError, URLError, HTTPException):
            raise SonosError("Could not reach the Sonos Control API.") from None
        if not data and method == "POST":
            return {}
        try:
            parsed = json.loads(data) if len(data) <= _LIMIT else None
        except (ValueError, RecursionError):
            parsed = None
        if not isinstance(parsed, dict):
            raise SonosError("Sonos returned an invalid response.")
        if parsed.get("success") is False or parsed.get("errorCode"):
            raise SonosError("Sonos did not accept this request.")
        return parsed


def _objects(value):
    return (item for item in value if isinstance(item, dict)) if isinstance(value, list) else ()


def _identifier(value):
    return isinstance(value, str) and value not in {".", ".."} and _IDENTIFIER.fullmatch(value) is not None


def _stable_id(identifier):
    return "sonos:" + sha256(identifier.encode()).hexdigest()[:24]


def _name(value):
    if isinstance(value, str):
        value = value.strip()
        if 1 <= len(value) <= 140 and value.isprintable():
            return value
    return None


def _logical_player(record, household):
    identifier = record.get("id")
    if not _identifier(identifier):
        return None
    capabilities = record.get("capabilities")
    if isinstance(capabilities, list) and "PLAYBACK" not in capabilities:
        return None
    info = record.get("deviceInfo")
    model = _name(info.get("modelDisplayName")) if isinstance(info, dict) else None
    return _Player(identifier, household, _name(record.get("name")) or "Sonos speaker", model or "Sonos")


def _player_groups(payload):
    groups = {}
    ambiguous = set()
    for record in _objects(payload.get("groups")):
        identifier = record.get("id")
        members = record.get("playerIds")
        if not _identifier(identifier) or not isinstance(members, list):
            continue
        group = _Group(identifier, _name(record.get("name")), _state_label(record.get("playbackState")))
        for member in members:
            if _identifier(member):
                existing = groups.setdefault(member, group)
                if existing.identifier != group.identifier:
                    ambiguous.add(member)
    return {member: group for member, group in groups.items() if member not in ambiguous}


def _volume(value):
    return int(value) if type(value) in (int, float) and value in range(101) else None


def _state_label(value):
    return _PLAYBACK_STATES.get(value) if isinstance(value, str) else None


def _boolean(value):
    if type(value) is bool:
        return value
    return {"true": True, "false": False}.get(value.lower()) if isinstance(value, str) else None


def _transport_settings(snapshot):
    if not isinstance(snapshot, dict):
        return {}
    state = snapshot.get("playbackState")
    policies = snapshot.get("availablePlaybackActions")
    policies = policies if isinstance(policies, dict) else {}
    settings = {}
    if state in ("PLAYBACK_STATE_PAUSED", "PLAYBACK_STATE_IDLE") and policies.get("canPlay") is not False:
        settings["play"] = "Play"
    if state in ("PLAYBACK_STATE_PLAYING", "PLAYBACK_STATE_BUFFERING"):
        if policies.get("canPause") is True:
            settings["pause"] = "Pause"
        elif policies.get("canStop") is True:
            settings["pause"] = "Stop"
    if policies.get("canSkipBack") is True:
        settings["previous"] = "Previous Track"
    if policies.get("canSkip") is True:
        settings["next"] = "Next Track"
    return settings
