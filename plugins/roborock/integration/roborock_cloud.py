"""Passwordless Roborock account access using the community python-roborock SDK."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import re
from secrets import compare_digest, token_urlsafe
from threading import Lock
from time import monotonic
from urllib.parse import urlsplit

from .device_settings import label, reading
from .plugin_alerts import PluginAuthorizationRejected
from .roborock_map import bounded_map_channel, render_map, room_segment


_EMAIL = re.compile(r"[^\s@\x00-\x20\x7f]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\Z")
_HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+roborock\.com\Z")
_DEVICE_ID = re.compile(r"[a-zA-Z0-9_-]{1,160}\Z")
_CHALLENGE_ID = re.compile(r"[a-zA-Z0-9_-]{32}\Z")
_CHALLENGE_SECONDS = 600
_SEND_COOLDOWN = 45
_VERIFY_COOLDOWN = 2
_MAX_ATTEMPTS = 4
_INVENTORY_INTERVAL = 45 * 60
_STATUS_INTERVAL = 60
_ROUTINE_INTERVAL = 10 * 60
_MQTT_TIMEOUT = 8
_DEVICE_TIMEOUT = 5
_MAP_TIMEOUT = 12
_MAP_INTERVAL = 25
_MAP_CACHE_ENTRIES = 8
_ROOM_LOOKUP_TIMEOUT = 4
_ROOM_MAPPING_INTERVAL = 10 * 60
_CURRENT_ROOM = "currentCleaningRoom"
_EXPIRED = "Roborock no longer accepts this session. Request a new email code to reconnect."
_RATE_LIMIT = "Roborock is limiting requests. Wait a few minutes and try again."
_INVALID_SESSION = "The saved Roborock session is invalid. Reconnect the Roborock account."
_MISSING_CHALLENGE = "This Roborock sign-in has expired. Request a new email code."
_UNEXPECTED_ORIGIN = "Roborock returned an unexpected server address."
_KINDS = {"robot.vacuum.cleaner": "vacuum", "roborock.wetdryvac": "vacuum",
          "roborock.wm": "appliance", "roborock.mower": "mower"}
_VACUUM_ACTIONS = {
    "start": ("Start cleaning", "app_start", True),
    "pause": ("Pause cleaning", "app_pause", False),
    "stop": ("Stop cleaning", "app_stop", False),
    "dock": ("Return to dock", "app_charge", True),
}
_VACUUM_ONLY = "vacuum-only"
_ROUTINE_PREFIX = "routine-"
_ROUTINE_TIMEOUT = 12
_ROUTINE_START_WINDOW = 2 * _STATUS_INTERVAL
_ROUTINE_PREFLIGHT_TIMEOUT = 2
_CONTROL_UNAVAILABLE = "Roborock controls require an online, supported robot. Reconnect older account sessions to enable controls."
_STATUS_UNAVAILABLE = "Could not read robot status from Roborock. Room Remote will retry shortly."
_MAP_UNAVAILABLE = "Roborock did not provide a usable floor map. Check for a saved map in the Roborock app."


class RoborockCloudError(RuntimeError):
    """An error safe to present in Room Remote Client and server logs."""


class _RateLimited(RoborockCloudError):
    pass


class _ExpiredSession(RoborockCloudError):
    pass


class _AuthorizationRejected(_ExpiredSession, PluginAuthorizationRejected):
    pass


@dataclass
class _Challenge:
    identifier: str
    email: str
    client: object
    expires: float
    attempts: int = 0
    retry_at: float = 0


@dataclass(frozen=True)
class _Robot:
    device: object
    product: object
    room_names: dict[str, str]

    @property
    def supports_v1(self):
        return (self.device.pv == "1.0" and isinstance(key := self.device.local_key, str)
                and bool(re.fullmatch(r"[\x21-\x7e]{16}", key)))


@dataclass
class _RoutineRun:
    name: str
    requested_at: float
    confirmed: bool = False
    clean_time: int | None = None


class RoborockCloudLogin:
    def __init__(self):
        self._lock = Lock()
        self._challenge = None
        self._send_after = 0

    def begin(self, email: str) -> str:
        email = _valid_email(email)
        with self._lock:
            now = monotonic()
            if now < self._send_after:
                raise RoborockCloudError("Wait 45 seconds before requesting another Roborock code.")
            self._send_after = now + _SEND_COOLDOWN
            try:
                client = _run(_request_code, email, message="Could not send the Roborock code. Try again shortly.")
            except _RateLimited:
                self._send_after = monotonic() + 5 * 60
                raise
            identifier = token_urlsafe(24)
            self._challenge = _Challenge(identifier, email, client, monotonic() + _CHALLENGE_SECONDS)
            return identifier

    def finish(self, challenge_id: str, code: str) -> dict:
        if not isinstance(challenge_id, str) or not _CHALLENGE_ID.fullmatch(challenge_id):
            raise RoborockCloudError(_MISSING_CHALLENGE)
        if not isinstance(code, str) or not re.fullmatch(r"[0-9]{4,8}", code.strip()):
            raise RoborockCloudError("Enter the numeric verification code from the Roborock email.")
        with self._lock:
            challenge = self._challenge
            now = monotonic()
            if challenge is None or not compare_digest(challenge_id, challenge.identifier):
                raise RoborockCloudError(_MISSING_CHALLENGE)
            if now >= challenge.expires or challenge.attempts >= _MAX_ATTEMPTS:
                self._challenge = None
                raise RoborockCloudError(_MISSING_CHALLENGE)
            if now < challenge.retry_at:
                raise RoborockCloudError("Wait a moment before submitting another Roborock code.")
            challenge.attempts += 1
            challenge.retry_at = now + _VERIFY_COOLDOWN
            try:
                session = _run(_exchange_code, challenge, code.strip(), message="Roborock could not complete email sign-in. Try again shortly.")
            except _RateLimited:
                challenge.retry_at = monotonic() + 60
                raise
            self._challenge = None
            return session

    def cancel(self) -> None:
        with self._lock:
            self._challenge = None


class RoborockCloudProvider:
    def __init__(self, session: dict | None = None):
        self._session = session
        self._lock = Lock()
        self._rows = []
        self._inventory_rows = []
        self._robots = {}
        self._maps = OrderedDict()
        self._room_mappings = {}
        self._ready_robots = set()
        self._vacuum_modes = {}
        self._routines = {}
        self._routine_runs: dict[str, _RoutineRun] = {}
        self._refresh_at = 0
        self._status_at = 0
        self._routines_at = 0
        self.discovery_warning = None

    def validate_cloud(self) -> int:
        if self._session is None:
            raise RoborockCloudError("Connect a Roborock account with an email verification code.")
        with self._lock:
            return len(self._refresh())

    def discover(self) -> list[dict]:
        if self._session is None:
            return []
        with self._lock:
            now = monotonic()
            if now >= self._refresh_at:
                self._refresh()
            if self._robots and now >= self._status_at:
                self._refresh_status()
            return list(self._rows)

    def _refresh(self) -> list[dict]:
        try:
            rows, robots = _run(_inventory, _validated_session(self._session),
                                message="Could not read Roborock inventory. Room Remote will retry shortly.")
        except RoborockCloudError as error:
            self.discovery_warning = str(error)
            self._rows = [{**row, "isReachable": False, "state": None, "readings": [], "settings": []}
                          for row in self._rows]
            self._robots = {}
            self._maps.clear()
            self._room_mappings.clear()
            self._ready_robots.clear()
            self._vacuum_modes.clear()
            self._routines.clear()
            self._routine_runs.clear()
            retry = 60 * 60 if isinstance(error, _ExpiredSession) else 15 * 60 if isinstance(error, _RateLimited) else 5 * 60
            self._refresh_at = monotonic() + retry
            raise
        self._rows = self._inventory_rows = rows
        self._robots = robots
        for identifier in self._maps.keys() - robots.keys():
            self._maps.pop(identifier)
        for identifier in self._routine_runs.keys() - robots.keys():
            self._routine_runs.pop(identifier)
        self._ready_robots.clear()
        self._vacuum_modes.clear()
        self._routines.clear()
        self._room_mappings.clear()
        self._status_at = 0
        self._routines_at = 0
        self.discovery_warning = None
        self._refresh_at = monotonic() + _INVENTORY_INTERVAL
        return rows

    def _refresh_status(self) -> None:
        self._status_at = monotonic() + _STATUS_INTERVAL
        controllable_robots = {key: robot for key, robot in self._robots.items() if robot.supports_v1}
        if not controllable_robots:
            return
        saved = _validated_session(self._session)
        if "mqtt" not in saved:
            self.discovery_warning = "Reconnect your Roborock account with a new email code to enable robot controls."
            return
        try:
            observed = _run(_robot_details, saved, controllable_robots, self._vacuum_modes, self._room_mappings,
                            timeout=_MQTT_TIMEOUT, message=_STATUS_UNAVAILABLE)
            details = {identifier: fields for identifier, (fields, _) in observed.items()}
            self.discovery_warning = None if details else _STATUS_UNAVAILABLE
        except RoborockCloudError as error:
            observed = {}
            details = {}
            self.discovery_warning = str(error)
        for identifier, run in list(self._routine_runs.items()):
            if identifier not in observed:
                self._routine_runs.pop(identifier)
                continue
            fields, status = observed[identifier]
            keep, show = _routine_progress(run, status, monotonic())
            if not keep:
                self._routine_runs.pop(identifier)
            if show:
                fields["readings"].append(reading("activeRoutine", "Active routine", run.name))
        self._ready_robots = {key for key, fields in details.items() if fields.get("settings")}
        if self._ready_robots and monotonic() >= self._routines_at:
            self._refresh_routines(saved)
        for identifier in self._ready_robots:
            details[identifier]["settings"].extend(
                _action_setting(key, name, confirm=True)
                for key, name in self._routines.get(identifier, {}).items()
            )
        self._rows = [{**row, **details.get(row["id"], {})} for row in self._inventory_rows]

    def _refresh_routines(self, saved):
        self._routines_at = monotonic() + _ROUTINE_INTERVAL
        try:
            self._routines = _run(_robot_routines, saved, self._robots, timeout=_ROUTINE_TIMEOUT,
                                  message="Roborock routines are temporarily unavailable.")
        except RoborockCloudError:
            self._routines = {}

    def set_setting(self, device: dict, setting: str, value) -> dict | None:
        action = _VACUUM_ACTIONS.get(setting)
        if value is not None:
            raise RoborockCloudError("This Roborock setting is unavailable.")
        with self._lock:
            identifier = device.get("id")
            if not isinstance(identifier, str) or identifier not in self._ready_robots or device.get("isReachable") is False:
                raise RoborockCloudError(_CONTROL_UNAVAILABLE)
            robot = self._robots[identifier].device
            saved = _validated_session(self._session)
            routine_name = None
            try:
                if action is not None:
                    _run(_robot_action, saved, robot, action[1], timeout=_MQTT_TIMEOUT,
                         message="Roborock did not confirm the command. Check the robot’s state.")
                elif setting == _VACUUM_ONLY and (mode := self._vacuum_modes.get(identifier)):
                    _run(_robot_vacuum_only, saved, robot, mode, timeout=_MQTT_TIMEOUT,
                         message="Roborock did not confirm a vacuum-only clean. Check the robot’s state and cleaning mode.")
                elif setting in self._routines.get(identifier, {}):
                    routine_name = _run(_robot_routines, saved, self._robots, (identifier, setting),
                                        timeout=_ROUTINE_TIMEOUT + _ROUTINE_PREFLIGHT_TIMEOUT,
                                        message="Roborock did not confirm the routine. Check the robot’s state.")
                else:
                    raise RoborockCloudError("This Roborock setting is unavailable.")
            finally:
                self._status_at = 0
            self._room_mappings.pop(identifier, None)
            removed = {_CURRENT_ROOM}
            if setting != "pause":
                removed.add("activeRoutine")
                previous = self._routine_runs.pop(identifier, None)
                if routine_name:
                    now = monotonic()
                    # Two accepted commands before any observed start cannot be attributed to one routine.
                    if previous is None or previous.confirmed or now - previous.requested_at >= _ROUTINE_START_WINDOW:
                        self._routine_runs[identifier] = _RoutineRun(routine_name, now)
            readings = device.get("readings", [])
            if any(item["id"] in removed for item in readings):
                return {**device, "readings": [item for item in readings if item["id"] not in removed]}
            return None

    def send(self, _device: dict, _command: dict) -> None:
        raise RoborockCloudError("Use the controls shown on a supported Roborock robot’s device card.")

    def map_snapshot(self, identifier: str) -> dict:
        with self._lock:
            robot = self._robots.get(identifier)
            if robot is None or not robot.supports_v1:
                raise RoborockCloudError("This Roborock device does not offer maps through its account connection.")
            saved = _validated_session(self._session)
            if "mqtt" not in saved:
                raise RoborockCloudError("Reconnect the Roborock account with an email code to enable maps.")
            cached = self._maps.pop(identifier, None)
            if cached is None or monotonic() >= cached[0]:
                message, delay = None, _MAP_INTERVAL
                try:
                    snapshot = _run(_robot_map, saved, identifier, robot.device, timeout=_MAP_TIMEOUT,
                                    message=_MAP_UNAVAILABLE)
                except RoborockCloudError as error:
                    snapshot = cached[1] if cached is not None and not isinstance(error, _ExpiredSession) else None
                    message = str(error)
                    delay = 180 if isinstance(error, _RateLimited) else 15
                cached = (monotonic() + delay, snapshot, message)
            self._maps[identifier] = cached
            if len(self._maps) > _MAP_CACHE_ENTRIES:
                self._maps.popitem(last=False)
            _, snapshot, message = cached
            if message is None:
                return snapshot
            if snapshot is None:
                raise RoborockCloudError(message)
            return {**snapshot, "stale": True}


def _valid_email(email: object) -> str:
    if isinstance(email, str):
        email = email.strip()
        if len(email) <= 254 and _EMAIL.fullmatch(email):
            return email
    raise RoborockCloudError("Enter the email address used to sign into the Roborock app.")


def _roborock_url(url: object, *, origin: bool) -> str:
    if not isinstance(url, str) or not url or any(not 33 <= ord(c) <= 126 for c in url):
        raise RoborockCloudError(_UNEXPECTED_ORIGIN)
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise RoborockCloudError(_UNEXPECTED_ORIGIN) from None
    if (parts.scheme != "https" or host is None or not _HOST.fullmatch(host) or port not in (None, 443)
            or parts.netloc.lower() not in (host, f"{host}:443") or "#" in url or "?" in url
            or (origin and parts.path not in ("", "/"))):
        raise RoborockCloudError(_UNEXPECTED_ORIGIN)
    return f"https://{host}" if origin else url


def _validated_session(value: object) -> dict:
    if not isinstance(value, dict) or type(value.get("version")) is not int or value["version"] != 1:
        raise _ExpiredSession(_INVALID_SESSION)
    try:
        clean = {
            "version": 1,
            "email": _valid_email(value.get("email")),
            "accountAPI": _roborock_url(value.get("accountAPI"), origin=True),
            "homeAPI": _roborock_url(value.get("homeAPI"), origin=True),
        }
        for key in ("token", "hawkID", "hawkSession", "hawkKey"):
            secret = value.get(key)
            if not isinstance(secret, str) or not re.fullmatch(r"[\x21-\x7e]{1,4096}", secret):
                raise RoborockCloudError(_INVALID_SESSION)
            clean[key] = secret
        mqtt = _validated_mqtt(value.get("mqtt"), clean["hawkID"])
        if mqtt is not None:
            clean["mqtt"] = mqtt
        return clean
    except RoborockCloudError:
        raise _ExpiredSession(_INVALID_SESSION) from None


def _validated_mqtt(value: object, user: str) -> dict | None:
    if (not isinstance(value, dict) or not _DEVICE_ID.fullmatch(user)
            or not isinstance(key := value.get("key"), str) or not re.fullmatch(r"[\x21-\x7e]{1,4096}", key)
            or not isinstance(broker := value.get("broker"), str) or len(broker) > 300
            or not broker.isascii() or any(not 33 <= ord(c) <= 126 for c in broker)):
        return None
    try:
        parts = urlsplit(broker)
        host = parts.hostname
        if (parts.scheme != "ssl" or host is None or not _HOST.fullmatch(host)
                or parts.port != 8883 or parts.netloc.lower() != f"{host}:8883"
                or parts.path not in ("", "/") or "#" in broker or "?" in broker):
            return None
    except ValueError:
        return None
    return {"broker": f"ssl://{host}:8883", "key": key}


def _sdk():
    try:
        import aiohttp
        from roborock import exceptions as errors
        from roborock.data import Reference, RRiot, UserData
        from roborock.web_api import RoborockApiClient
    except ImportError:
        raise RoborockCloudError("This Room Remote Server does not have direct Roborock account support installed.") from None
    # The SDK logs rejected request bodies and invalid response fields. Keep authentication data out of logs.
    for name in ("roborock.web_api", "roborock.data.containers", "roborock.mqtt.roborock_session",
                 "roborock.devices.rpc.v1_channel", "roborock.devices.transport.mqtt_channel",
                 "roborock.protocols.v1_protocol"):
        logging.getLogger(name).setLevel(logging.CRITICAL + 1)
    return aiohttp, errors, RoborockApiClient, (UserData, RRiot, Reference)


def _run(action, *arguments, message: str, timeout: int = 25):
    aiohttp, errors, client, data = _sdk()
    try:
        return asyncio.run(asyncio.wait_for(action(aiohttp, errors, client, data, *arguments), timeout=timeout))
    except (errors.RoborockRateLimit, errors.RoborockTooFrequentCodeRequests, errors.RoborockTooManyRequest):
        raise _RateLimited(_RATE_LIMIT) from None
    except errors.RoborockInvalidCredentials:
        raise _ExpiredSession(_EXPIRED) from None
    except errors.RoborockInvalidCode:
        raise RoborockCloudError("Roborock rejected the verification code. Check the email or request a new code.") from None
    except (errors.RoborockAccountDoesNotExist, errors.RoborockNoResponseFromBaseURL, errors.RoborockInvalidEmail):
        raise RoborockCloudError("Roborock could not find this account. Check the email and region in the Roborock app.") from None
    except (errors.RoborockInvalidUserAgreement, errors.RoborockNoUserAgreement):
        raise RoborockCloudError("Open the Roborock app and review any pending account agreement, then request a new code.") from None
    except (errors.RoborockException, aiohttp.ClientError, TimeoutError, OSError, TypeError, ValueError, KeyError, AttributeError):
        raise RoborockCloudError(message) from None


class _VendorHTTP:
    def __init__(self, session):
        self._session = session

    def request(self, method, url, **kwargs):
        return self._session.request(method, _roborock_url(url, origin=False), allow_redirects=False, **kwargs)


@asynccontextmanager
async def _transport(aiohttp, errors):
    async def check_response(response):
        if response.status == 429:
            raise errors.RoborockRateLimit()
        if response.status == 401:
            raise _AuthorizationRejected(_EXPIRED)
        if response.status == 403:
            raise errors.RoborockInvalidCredentials()
        response.raise_for_status()

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12), trust_env=False,
                                    raise_for_status=check_response) as session:
        yield _VendorHTTP(session)


async def _request_code(aiohttp, errors, client_type, _data, email):
    async with _transport(aiohttp, errors) as transport:
        client = client_type(username=email, session=transport)
        try:
            await client.request_code_v4()
            _roborock_url(await client.base_url, origin=True)
        finally:
            client.session = None
    return client


async def _exchange_code(aiohttp, errors, _client_type, _data, challenge, code):
    client = challenge.client
    async with _transport(aiohttp, errors) as transport:
        client.session = transport
        try:
            signed_in = await client.code_login_v4(code)
            account_api = await client.base_url
        finally:
            client.session = None
    rriot = signed_in.rriot
    return _validated_session({
        "version": 1,
        "email": challenge.email,
        "accountAPI": account_api,
        "homeAPI": rriot.r.a,
        "token": signed_in.token,
        "hawkID": rriot.u,
        "hawkSession": rriot.s,
        "hawkKey": rriot.h,
        "mqtt": {"key": rriot.k, "broker": rriot.r.m},
    })


def _credentials(data, saved):
    user_data, rriot, reference = data
    mqtt = saved.get("mqtt", {})
    return user_data(token=saved["token"], rriot=rriot(
        u=saved["hawkID"], s=saved["hawkSession"], h=saved["hawkKey"], k=mqtt.get("key", ""),
        r=reference(a=saved["homeAPI"], m=mqtt.get("broker")),
    ))


async def _inventory(aiohttp, errors, client_type, data, saved):
    async with _transport(aiohttp, errors) as transport:
        client = client_type(username=saved["email"], base_url=saved["accountAPI"], session=transport)
        home = await client.get_home_data_v3(_credentials(data, saved))
    rooms = home.rooms_name_map
    rows, robots = [], {}
    for device, product in home.device_products.values():
        if (row := _device_row(device, product, rooms)) is None:
            continue
        rows.append(row)
        if product.category.value == "robot.vacuum.cleaner":
            robot = robots[row["id"]] = _Robot(device, product, rooms)
            if robot.supports_v1 and "mqtt" in saved:
                row["mapAvailable"] = True
    return rows, robots


@asynccontextmanager
async def _robot_channels(data, saved):
    from roborock.devices.cache import DeviceCache, NoCache
    from roborock.devices.rpc.v1_channel import create_v1_channel
    from roborock.mqtt.roborock_session import create_lazy_mqtt_session
    from roborock.protocol import create_mqtt_params

    if _validated_mqtt(saved.get("mqtt"), saved["hawkID"]) is None:
        raise RoborockCloudError(_CONTROL_UNAVAILABLE)
    credentials = _credentials(data, saved)
    params = create_mqtt_params(credentials.rriot)
    params.verify_tls = True
    params.timeout = _DEVICE_TIMEOUT
    session = await create_lazy_mqtt_session(params)
    cache = NoCache()

    def channel(device):
        return create_v1_channel(credentials, params, session, device, DeviceCache(device.duid, cache))

    try:
        yield channel
    finally:
        await session.close()


async def _robot_details(aiohttp, errors, _client_type, data, saved, robots, vacuum_modes, room_mappings):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _MQTT_TIMEOUT - 0.5
    async with _robot_channels(data, saved) as channel:
        async def read_status(identifier, robot):
            try:
                target = channel(robot.device)
                rpc = target.mqtt_rpc_channel
                result = await _read_robot_status(rpc, _DEVICE_TIMEOUT)
                if result is None:
                    return identifier, None
                if (identifier not in vacuum_modes and _can_start_fresh(result)
                        and type(result.get("water_box_mode")) is int):
                    try:
                        vacuum_modes[identifier] = await asyncio.wait_for(
                            _vacuum_mode(rpc, robot.product), 2,
                        )
                    except (errors.RoborockException, TimeoutError, TypeError, ValueError):
                        vacuum_modes[identifier] = None
                fields = _status_fields(result, vacuum_modes.get(identifier))
                floor = _cleaning_map(result)
                if floor is None:
                    room_mappings.pop(identifier, None)
                elif fields is not None and robot.room_names:
                    try:
                        async with asyncio.timeout_at(min(deadline, loop.time() + _ROOM_LOOKUP_TIMEOUT)):
                            name, latest = await _robot_cleaning_room(
                                target, rpc, identifier, robot.room_names, room_mappings, floor,
                            )
                            if latest is not None and (updated := _status_fields(latest, vacuum_modes.get(identifier))) is not None:
                                fields, result = updated, latest
                            if room := reading(_CURRENT_ROOM, "Current room", name):
                                fields["readings"].append(room)
                    except (errors.RoborockException, aiohttp.ClientError, TimeoutError, OSError, TypeError, ValueError):
                        pass
                return identifier, (fields, result) if fields is not None else None
            except (errors.RoborockException, TimeoutError):
                return identifier, None

        results = await asyncio.gather(*(read_status(identifier, robot) for identifier, robot in robots.items()))
        return {identifier: fields for identifier, fields in results if fields is not None}


async def _robot_action(_aiohttp, _errors, _client_type, data, saved, device, command):
    async with _robot_channels(data, saved) as channel:
        await channel(device).mqtt_rpc_channel.send_command(command)


async def _read_robot_status(rpc, timeout):
    return _status_result(await asyncio.wait_for(rpc.send_command("get_status"), timeout))


async def _vacuum_mode(rpc, product):
    from roborock.data.v1.v1_clean_modes import CleaningMode, get_cleaning_mode_options, get_cleaning_mode_parameters
    from roborock.devices.traits.v1.device_features import DeviceTraitsConverter

    features = DeviceTraitsConverter(product).convert(await rpc.send_command("app_get_init_status"))
    if CleaningMode.VACUUM in get_cleaning_mode_options(features):
        return get_cleaning_mode_parameters(CleaningMode.VACUUM, features)
    return None


def _can_start_fresh(status):
    from roborock.data.v1.v1_code_mappings import RoborockStateCode

    return status is not None and status.get("state") in (
        RoborockStateCode.idle.value, RoborockStateCode.charging.value, RoborockStateCode.charging_complete.value,
    ) and status.get("in_cleaning", 0) == 0


def _is_cleaning(state):
    from roborock.data.v1.v1_code_mappings import RoborockStateCode

    return state in (
        RoborockStateCode.cleaning, RoborockStateCode.spot_cleaning, RoborockStateCode.zoned_cleaning,
        RoborockStateCode.segment_cleaning, RoborockStateCode.robot_status_mopping,
        RoborockStateCode.clean_mop_cleaning, RoborockStateCode.clean_mop_mopping, RoborockStateCode.segment_mopping,
        RoborockStateCode.segment_clean_mop_cleaning, RoborockStateCode.segment_clean_mop_mopping,
        RoborockStateCode.zoned_mopping, RoborockStateCode.zoned_clean_mop_cleaning,
        RoborockStateCode.zoned_clean_mop_mopping,
    )


def _cleaning_map(status):
    from roborock.data.v1.v1_code_mappings import RoborockStateCode
    from roborock.data.v1.v1_containers import StatusV2

    if status is not None and not status.get("is_locating") and _is_cleaning(RoborockStateCode(status["state"])):
        map_status = status.get("map_status")
        if type(map_status) is int and 0 <= map_status <= 255:
            return StatusV2(map_status=map_status).current_map


def _room_mapping(payload, room_names):
    if not isinstance(payload, list) or len(payload) > 31:
        return {}
    if len(payload) == 2 and type(payload[0]) is int:
        payload = [payload]
    mapping = {}
    for entry in payload:
        if (isinstance(entry, list) and len(entry) >= 2 and type(entry[0]) is int and 1 <= entry[0] <= 31
                and type(entry[1]) in (str, int)):
            if name := _label(room_names.get(str(entry[1]))):
                mapping[entry[0]] = name
    return mapping


async def _robot_cleaning_room(target, rpc, identifier, room_names, room_mappings, floor):
    segment = room_segment(await bounded_map_channel(target).send_command("get_map_v1"))
    if segment is None:
        return None, None
    cached = room_mappings.get(identifier)
    use_cached = cached is not None and cached[0] == floor and monotonic() < cached[1] and segment in cached[2]
    mapping = cached[2] if use_cached else _room_mapping(await rpc.send_command("get_room_mapping"), room_names)
    # Floor segment IDs are reused. Confirm the robot stayed on the same floor
    # and is still cleaning after reading the current map and room mapping.
    latest = await _read_robot_status(rpc, _DEVICE_TIMEOUT)
    if _cleaning_map(latest) != floor:
        room_mappings.pop(identifier, None)
        return None, latest
    name = mapping.get(segment)
    if not use_cached and name is not None:
        room_mappings[identifier] = (floor, monotonic() + _ROOM_MAPPING_INTERVAL, mapping)
    return name, latest


def _routine_progress(run, status, now):
    from roborock.data.v1.v1_code_mappings import RoborockInCleaning, RoborockStateCode

    state = RoborockStateCode(status["state"])
    cleaning = _is_cleaning(state)
    clean_time = status.get("clean_time")
    clean_time = clean_time if type(clean_time) is int and clean_time >= 0 else None
    if not run.confirmed:
        elapsed = now - run.requested_at
        if elapsed >= _ROUTINE_START_WINDOW:
            return False, False
        if not cleaning:
            return _can_start_fresh(status) or state in (RoborockStateCode.starting,
                                                         RoborockStateCode.attaching_the_mop), False
        # A robot already cleaning longer than this request indicates a different job.
        if clean_time is not None and clean_time > elapsed + _ROUTINE_PREFLIGHT_TIMEOUT:
            return False, False
        run.confirmed = True

    if clean_time is not None and run.clean_time is not None and clean_time < run.clean_time:
        return False, False
    if clean_time is not None:
        run.clean_time = clean_time
    if cleaning:
        return True, True

    in_cleaning = status.get("in_cleaning")
    if state is RoborockStateCode.paused and in_cleaning != RoborockInCleaning.complete.value:
        return True, True
    unfinished = type(in_cleaning) is int and in_cleaning in (
        RoborockInCleaning.global_clean_not_complete.value, RoborockInCleaning.zone_clean_not_complete.value,
        RoborockInCleaning.segment_clean_not_complete.value,
    )
    return unfinished and state in (
        RoborockStateCode.returning_home, RoborockStateCode.docking, RoborockStateCode.charging,
        RoborockStateCode.going_to_wash_the_mop, RoborockStateCode.washing_the_mop, RoborockStateCode.washing_the_mop_2,
        RoborockStateCode.back_to_dock_washing_duster,
    ), False


async def _robot_vacuum_only(_aiohttp, _errors, _client_type, data, saved, device, mode):
    async with _robot_channels(data, saved) as channel:
        rpc = channel(device).mqtt_rpc_channel
        status = _status_result(await rpc.send_command("get_status"))
        if not _can_start_fresh(status) or type(status.get("water_box_mode")) is not int:
            raise RoborockCloudError("The Roborock must be idle or docked to start a new vacuum-only clean.")
        await rpc.send_command("set_clean_motor_mode", params=mode)
        status = _status_result(await rpc.send_command("get_status"))
        if not _can_start_fresh(status) or any(status.get(key) != value for key, value in mode[0].items()):
            raise RoborockCloudError("Roborock did not confirm Vacuum Only mode. Check the mode in the Roborock app.")
        await rpc.send_command("app_start")


async def _robot_routines(aiohttp, errors, client_type, data, saved, robots, execute=None):
    async with _transport(aiohttp, errors) as transport:
        client = client_type(username=saved["email"], base_url=saved["accountAPI"], session=transport)
        credentials = _credentials(data, saved)
        results = await asyncio.gather(*(client.get_scenes(credentials, robot.device.duid) for robot in robots.values()))
        owners = {}
        routines = {}
        for identifier, scenes in zip(robots, results):
            routines[identifier] = {}
            for scene in scenes:
                if type(scene.id) is not int or not 0 < scene.id <= 2**63 - 1:
                    continue
                owners.setdefault(scene.id, set()).add(identifier)
                if name := _label(scene.name):
                    routines[identifier][scene.id] = name
        scoped = {
            identifier: {f"{_ROUTINE_PREFIX}{key}": name for key, name in scenes.items() if owners[key] == {identifier}}
            for identifier, scenes in routines.items()
        }
        if execute is not None:
            identifier, key = execute
            name = scoped.get(identifier, {}).get(key)
            if name is None:
                raise RoborockCloudError("This routine is no longer available for this Roborock.")
            status = None
            try:
                async with _robot_channels(data, saved) as channel:
                    rpc = channel(robots[identifier].device).mqtt_rpc_channel
                    status = await _read_robot_status(rpc, _ROUTINE_PREFLIGHT_TIMEOUT)
            except (errors.RoborockException, aiohttp.ClientError, OSError, TypeError, ValueError):
                # A failed observation leaves the routine usable without claiming which job is running.
                pass
            await client.execute_scene(credentials, int(key.removeprefix(_ROUTINE_PREFIX)))
            return name[:180] if _can_start_fresh(status) else None
        return scoped


async def _robot_map(_aiohttp, _errors, _client_type, data, saved, identifier, device):
    async with _robot_channels(data, saved) as channel:
        payload = await bounded_map_channel(channel(device)).send_command("get_map_v1")
    return render_map(identifier, payload)


def _status_result(result):
    if isinstance(result, list) and len(result) == 1:
        result = result[0]
    return result if isinstance(result, dict) and type(result.get("state")) is int else None


def _action_setting(key, name, *, confirm, hint=None):
    setting = {"id": key, "label": name, "kind": "action", "confirm": confirm}
    if hint:
        setting["hint"] = hint
    return setting


def _status_fields(result, vacuum_mode):
    from roborock.data.v1.v1_code_mappings import RoborockErrorCode, RoborockStateCode

    state = RoborockStateCode(result["state"])
    if state is RoborockStateCode.unknown:
        return None
    online = state is not RoborockStateCode.device_offline
    readings = []
    if type(battery := result.get("battery")) is int and 0 <= battery <= 100:
        readings.append(reading("battery", "Battery", battery, "%"))
    if type(error := result.get("error_code")) is int and error > 0:
        readings.append(reading("error", "Error", label(RoborockErrorCode(error).display_name)))
    readings.append(reading("updatedAt", "Updated", datetime.now(timezone.utc).isoformat(timespec="seconds")))
    settings = [_action_setting(key, name, confirm=confirm)
                for key, (name, _, confirm) in _VACUUM_ACTIONS.items()] if online else []
    if vacuum_mode and _can_start_fresh(result):
        settings.append(_action_setting(_VACUUM_ONLY, "Vacuum Only", confirm=True,
                                        hint="Starts cleaning in Vacuum Only mode and leaves that mode selected afterward."))
    return {"isReachable": online, "state": label(state.display_name), "readings": readings, "settings": settings}


def _device_row(device, product, rooms: dict) -> dict | None:
    kind = _KINDS.get(product.category.value)
    if kind is None or not isinstance(device.duid, str) or not _DEVICE_ID.fullmatch(device.duid):
        return None
    online = device.online if type(device.online) is bool else None
    return {
        "id": f"roborock:cloud:{device.duid}",
        "name": _label(device.name) or _label(product.name) or "Roborock device",
        "provider": "roborock",
        "kind": kind,
        "room": _label(rooms.get(str(device.room_id))),
        "model": _label(product.model),
        "address": None,
        "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
        "isOn": None,
        "brightness": None,
        "color": None,
        "kelvin": None,
        "isReachable": online,
        "state": "Online" if online else "Offline" if online is False else None,
        "unit": None,
    }


def _label(value: object) -> str | None:
    if isinstance(value, str):
        return " ".join(value.split())[:200] or None
    return None
