"""Appliance inventory and explicitly supported SmartHQ Digital Twin controls."""

from __future__ import annotations

from collections.abc import Callable
import json
import re
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .device_settings import _valid, choices, number, reading
from .plugin_alerts import PluginAuthorizationRejected
from .provider_plugins import ProviderRefreshUnavailable


# GE Appliances' public integration uses this origin for Digital Twin /v2/device.
# https://github.com/geappliances/geappliances-smarthq-integration/blob/main/custom_components/smarthq/const.py
_DEFAULT_API_ORIGIN = "https://client.mysmarthq.com"
_OFFICIAL_SUFFIXES = (".geappliances.com", ".mysmarthq.com", ".smarthq.com")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")
_DEVICE_ID = re.compile(r"[a-zA-Z0-9_-]{1,240}\Z")
_DEVICE_PATH = "/v2/device"
_COMMAND_PATH = "/v2/command"
_PREFIX = "cloud.smarthq."
_HOOD_TYPE = _PREFIX + "device.hood"
_OVEN_TYPE = _PREFIX + "device.oven"
_DETAIL_TYPES = {"hood": _HOOD_TYPE, "oven": _OVEN_TYPE}
_MODE_PREFIX = _PREFIX + "type.mode."
_TUPLE_KEYS = ("serviceType", "domainType", "serviceDeviceType")
# GE lists distinct conventional and FPA hood service tuples.
_HOOD_SERVICES = {
    (f"{_PREFIX}service.{kind}", f"{_PREFIX}domain.{domain}", f"{_PREFIX}device.{component}"): (setting, name, kind)
    for kind, domain, component, setting, name in (
        ("mode", "speed", "hood.fan", "fanSpeed", "Fan Speed"),
        ("mode", "brightness", "hood.light", "lightLevel", "Light Level"),
        ("integer", "speed", "fan", "fanSpeed", "Fan Speed"),
        ("integer", "brightness", "light", "lightLevel", "Light Level"),
        ("toggle", "power", "hood", "hoodPower", "Hood Power"),
    )
}
_HOOD_MODES = {
    "fanSpeed": frozenset({"off", "low", "medium", "high", "boost", "auto", "on"}),
    "lightLevel": frozenset({"off", "dim", "low", "medium", "high", "on"}),
}
_VALUE_KEY = {"mode": "mode", "integer": "value", "toggle": "on"}
_CONTROL_ORDER = ("fanSpeed", "lightLevel", "hoodPower")
_OVEN_TOGGLES = {
    (_PREFIX + "service.toggle", _PREFIX + "domain." + domain, _PREFIX + "device.appliance"): (identifier, name)
    for domain, identifier, name in (("controls.lock", "controlLock", "Control Lock"), ("sabbath", "sabbathMode", "Sabbath Mode"))
}
_OVEN_TEMPERATURE_UNITS = (_PREFIX + "service.mode", _PREFIX + "domain.temperatureunits", _OVEN_TYPE)
_OVEN_UNIT_MODES = {_MODE_PREFIX + "fahrenheit": "Fahrenheit", _MODE_PREFIX + "celsius": "Celsius"}
_FIRMWARE_VERSION = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,63}\Z")
_RESPONSE_LIMIT = 8 * 1024 * 1024
_PAGE_LIMIT = 100
_SETUP = "Use an official HTTPS Digital Twin API server URL, or leave it blank for the default."


class SmartHQError(RuntimeError):
    """An error suitable for showing in Room Remote without exposing credentials."""


class _AuthorizationRejected(SmartHQError, PluginAuthorizationRejected):
    pass


class _TemporarilyUnavailable(SmartHQError, ProviderRefreshUnavailable):
    pass


def normalize_api_origin(value: str | None) -> str:
    """Use the public Digital Twin origin or validate a GE-provided override."""
    if value is None:
        return _DEFAULT_API_ORIGIN
    if not isinstance(value, str):
        raise SmartHQError(_SETUP)
    url = value.strip()
    if not url:
        return _DEFAULT_API_ORIGIN
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise SmartHQError(_SETUP) from None

    if (
        not host or not _HOST.fullmatch(host) or not host.endswith(_OFFICIAL_SUFFIXES)
        or parts.scheme != "https" or parts.username is not None or parts.password is not None
        or port not in (None, 443) or parts.netloc.lower() not in (host, f"{host}:443")
        or parts.path not in ("", "/") or "?" in url or "#" in url
        or any(not 33 <= ord(character) <= 126 for character in url)
    ):
        raise SmartHQError(_SETUP)
    return f"https://{host}"


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class SmartHQProvider:
    def __init__(self, token: str | Callable[[], str] | None = None, api_origin: str | None = None):
        self._token = token
        self._origin = normalize_api_origin(api_origin)
        self._previous_details = {}
        self.discovery_warning = None

    def validate_cloud(self) -> int:
        return len(self._inventory(self._access_token()))

    def shared_oauth_session(self, link_id: str) -> dict:
        from .vendor_oauth import OAuthAccess

        source = self._token
        if not isinstance(source, OAuthAccess) or source.record.get("linkID") != link_id:
            raise SmartHQError("The SmartHQ authorization changed.")
        return source.session()

    def discover(self) -> list[dict]:
        if self._token is None:
            return []
        token = self._access_token()
        rows = self._inventory(token)
        missing_details = set()
        latest_details = {}
        for row in rows:
            kind = row["kind"]
            if kind not in _DETAIL_TYPES:
                continue
            identifier = row["id"]
            try:
                detail = self._device_detail(identifier.removeprefix("smarthq:"), token, kind)
            except _TemporarilyUnavailable:
                missing_details.add(kind)
                if identifier in self._previous_details:
                    latest_details[identifier] = self._previous_details[identifier]
                    row.update(latest_details[identifier])
                continue
            except SmartHQError:
                missing_details.add(kind)
                continue
            presentation = _hood_presentation(detail) if kind == "hood" else _oven_presentation(detail)
            latest_details[identifier] = {key: presentation[key] for key in ("settings", "readings")}
            row.update(presentation)
        self._previous_details = latest_details
        subjects = [subject for kind, subject in (("hood", "hood settings"), ("oven", "oven readings"))
                    if kind in missing_details]
        self.discovery_warning = (f"SmartHQ inventory is available, but {' and '.join(subjects)} could not be refreshed."
                                  if subjects else None)
        return rows

    def send(self, device: dict, _command: dict) -> None:
        if device.get("kind") == "hood":
            raise SmartHQError("Use the controls shown in the SmartHQ hood’s details.")
        raise SmartHQError("This SmartHQ appliance is available for read-only monitoring in Room Remote.")

    def set_setting(self, device, setting, value):
        identifier = _text(device.get("id")).removeprefix("smarthq:")
        if (device.get("provider") != "smarthq" or device.get("kind") != "hood"
                or device.get("id") != "smarthq:" + identifier or not _DEVICE_ID.fullmatch(identifier)):
            raise SmartHQError("This SmartHQ hood setting is unavailable.")
        token = self._access_token()
        detail = self._device_detail(identifier, token, "hood")
        if _text(detail.get("presence")).upper() == "OFFLINE":
            raise SmartHQError("This SmartHQ hood is offline.")
        controls, _ = _hood_features(detail)
        control, service_types = controls.get(setting, (None, None))
        if control is None or not _valid(control, value):
            raise SmartHQError("SmartHQ does not currently allow this hood setting or value. Refresh the device.")
        service_type = service_types[0].removeprefix(_PREFIX + "service.")
        payload_value = value
        if service_type == "mode":
            payload_value = _MODE_PREFIX + value
        elif service_type == "integer":
            payload_value = int(value)
        result = _request(self._origin + _COMMAND_PATH, token, {
            "kind": "service#command",
            "deviceId": identifier,
            **dict(zip(_TUPLE_KEYS, service_types)),
            "command": {
                "commandType": f"{_PREFIX}command.{service_type}.set",
                _VALUE_KEY[service_type]: payload_value,
            },
        })
        outcome = result.get("outcome")
        if (result.get("error") or result.get("success") is False
                or (outcome is not None and outcome != _PREFIX + "outcome.success")):
            raise SmartHQError("SmartHQ did not confirm the hood command. Check the hood or refresh its status.")
        try:
            updated = _hood_presentation(self._device_detail(identifier, token, "hood"))
        except SmartHQError:
            raise SmartHQError("SmartHQ received the change, but the hood’s updated state could not be confirmed. Refresh the hood.") from None
        if (updated.get("isReachable") is not False
                and any(item["id"] == setting and item.get("value") != value for item in updated["settings"])):
            # The hub can receive the command response before the hood publishes its new state.
            sleep(0.6)
            try:
                updated = _hood_presentation(self._device_detail(identifier, token, "hood"))
            except SmartHQError:
                pass
        self._previous_details[device["id"]] = {key: updated[key] for key in ("settings", "readings")}
        return {**device, **updated}

    def _access_token(self):
        token = self._token() if callable(self._token) else self._token
        if not isinstance(token, str) or not token or not all(33 <= ord(character) <= 126 for character in token):
            raise SmartHQError("Connect SmartHQ with an authorized access token.")
        return token

    def _device_detail(self, identifier, token, kind):
        detail = _request(f"{self._origin}{_DEVICE_PATH}/{identifier}", token)
        if (detail.get("deviceId") != identifier or detail.get("deviceType") != _DETAIL_TYPES[kind]
                or not isinstance(detail.get("services"), list)):
            raise SmartHQError(f"SmartHQ did not return this {kind}’s service information.")
        return detail

    def _inventory(self, token) -> list[dict]:
        devices = {}
        seen_pages = set()
        received = 0
        for page in range(1, _PAGE_LIMIT + 1):
            # The published tutorial requests the first page without parameters.
            query = "?" + urlencode({"page": page}) if page > 1 else ""
            response = _request(self._origin + _DEVICE_PATH + query, token)
            items = response.get("devices")
            total = response.get("total")
            returned_page = response.get("page", page)
            if (not isinstance(items, list) or type(returned_page) is not int or returned_page != page
                    or (total is not None and (type(total) is not int or total < 0))):
                raise SmartHQError("SmartHQ returned an unexpected device list.")
            identifiers = tuple(_text(item.get("deviceId")) for item in items if isinstance(item, dict))
            if identifiers and identifiers in seen_pages:
                raise SmartHQError("SmartHQ returned a repeated device page.")
            seen_pages.add(identifiers)
            received += len(items)
            for item in items:
                if isinstance(item, dict) and (device := _device(item)) is not None:
                    devices.setdefault(device["id"], device)
            if total is None or received >= total:
                return sorted(devices.values(), key=lambda item: (item["name"].casefold(), item["id"]))
            if not items:
                break
        raise SmartHQError("SmartHQ did not finish returning the device list.")


def _request(url: str, token: str, command: dict | None = None) -> dict:
    request = Request(url, headers={"Accept": "application/json"})
    if command is not None:
        request.data = json.dumps(command).encode("utf-8")
        request.add_header("Content-Type", "application/json")
    request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with build_opener(_NoRedirects()).open(request, timeout=8) as response:
            payload = response.read(_RESPONSE_LIMIT + 1)
    except HTTPError as error:
        code = error.code
        error.close()
        if 300 <= code < 400:
            message = "SmartHQ redirected the request. Check the Digital Twin API server URL."
        elif code in (401, 403):
            message = "SmartHQ rejected the authorization. Reconnect through the SmartHQ account page."
        elif code == 404:
            message = "SmartHQ’s device endpoint was not found. Check the Digital Twin API server URL."
        elif code == 429:
            message = "SmartHQ is limiting requests. Try again later."
        else:
            message = f"SmartHQ returned HTTP {code}."
        failure = SmartHQError
        if code == 401:
            failure = _AuthorizationRejected
        elif code == 429 or 500 <= code <= 599:
            failure = _TemporarilyUnavailable
        raise failure(message) from None
    except (URLError, OSError):
        raise _TemporarilyUnavailable("Couldn’t reach SmartHQ. Check Room Remote’s internet connection.") from None

    if len(payload) > _RESPONSE_LIMIT:
        raise SmartHQError("SmartHQ returned an unusually large response.")
    if command is not None and not payload:
        return {}
    try:
        result = json.loads(payload)
    except (ValueError, RecursionError):
        raise SmartHQError("SmartHQ returned an unexpected response.") from None
    if not isinstance(result, dict):
        raise SmartHQError("SmartHQ returned an unexpected response.")
    return result


def _device(data: dict) -> dict | None:
    identifier = _text(data.get("deviceId"))
    device_type = _text(data.get("deviceType"))
    if not _DEVICE_ID.fullmatch(identifier) or device_type in {"cloud.smarthq.device.account", "cloud.smarthq.device.gateway"}:
        return None

    device_name = device_type.removeprefix("cloud.smarthq.device.").replace(".", " ").replace("-", " ")
    name = _text(data.get("nickname")) or _text(data.get("name")) or device_name.capitalize() or "SmartHQ appliance"
    presence = _text(data.get("presence")).upper()
    return {
        "id": f"smarthq:{identifier}",
        "name": name,
        "provider": "smarthq",
        "kind": "hood" if device_type == _HOOD_TYPE else "oven" if device_type == _OVEN_TYPE else "appliance",
        "room": None,
        "model": _text(data.get("modelNumber")) or _text(data.get("model")) or None,
        "address": None,
        "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
        "isOn": None,
        "brightness": None,
        "color": None,
        "kelvin": None,
        "isReachable": True if presence == "ONLINE" else False if presence == "OFFLINE" else None,
        "state": presence.capitalize() if presence in ("ONLINE", "OFFLINE") else None,
        "unit": None,
    }


def _hood_presentation(detail):
    controls, readings = _hood_features(detail)
    readings.extend(_device_diagnostics(detail, "Hood"))
    return _device_presentation(detail, readings, [control for control, _ in controls.values()])


def _oven_presentation(detail):
    # The public Digital Twin reports oven temperature limits in config, which are not a cavity reading.
    # https://github.com/geappliances/geappliances-smarthq-integration#current-limitations
    readings = {}
    seen = set()
    for service in detail["services"]:
        if not isinstance(service, dict) or not isinstance(service.get("state"), dict):
            continue
        service_types = tuple(_text(service.get(key)) for key in _TUPLE_KEYS)
        state = service["state"]
        if service_types in _OVEN_TOGGLES:
            identifier, name = _OVEN_TOGGLES[service_types]
            value = state.get("on") if type(state.get("on")) is bool else None
            metadata = {"kind": "toggle"}
        elif service_types == _OVEN_TEMPERATURE_UNITS:
            identifier, name = "temperatureUnits", "Oven Display Units"
            value = _OVEN_UNIT_MODES.get(_text(state.get("mode")))
            metadata = {"kind": "choice", "options": [{"id": unit, "label": unit} for unit in _OVEN_UNIT_MODES.values()]}
        else:
            continue
        if identifier in seen:
            readings.pop(identifier, None)
        elif report := reading(identifier, name, value):
            readings[identifier] = {**report, **metadata}
        seen.add(identifier)
    ordered = [readings[key] for key in ("controlLock", "sabbathMode", "temperatureUnits") if key in readings]
    return _device_presentation(detail, ordered + _device_diagnostics(detail, "Oven"), [])


def _device_presentation(detail, readings, settings):
    result = {"settings": settings, "readings": readings}
    presence = _text(detail.get("presence")).upper()
    if presence in ("ONLINE", "OFFLINE"):
        result.update(isReachable=presence == "ONLINE", state=presence.capitalize())
    return result


def _hood_features(detail):
    controls, readings = {}, {}
    seen = set()
    for service in detail["services"]:
        if not isinstance(service, dict):
            continue
        service_types = tuple(_text(service.get(key)) for key in _TUPLE_KEYS)
        definition = _HOOD_SERVICES.get(service_types)
        if definition is None:
            continue
        identifier, name, service_kind = definition
        if identifier in seen:
            # Multiple tuples for the same presentation leave the target ambiguous.
            controls.pop(identifier, None)
            readings.pop(identifier, None)
            continue
        seen.add(identifier)
        state = service.get("state")
        if not isinstance(state, dict):
            continue
        current = state.get(_VALUE_KEY[service_kind])
        config = service.get("config")
        control, display = _hood_value(identifier, name, service_kind, current, config if isinstance(config, dict) else {})
        if (report := reading(identifier, name, display)) is not None:
            readings[identifier] = report
        commands = service.get("supportedCommands")
        if (control is not None and state.get("disabled", False) is False and isinstance(commands, list)
                and f"{_PREFIX}command.{service_kind}.set" in commands):
            controls[identifier] = (control, service_types)
    return ({key: controls[key] for key in _CONTROL_ORDER if key in controls},
            [readings[key] for key in _CONTROL_ORDER if key in readings])


def _device_diagnostics(detail, device_name):
    reports = {}
    for service in detail["services"]:
        if not isinstance(service, dict) or not isinstance(service.get("state"), dict):
            continue
        state = service["state"]
        service_types = tuple(_text(service.get(key)) for key in _TUPLE_KEYS)
        if service_types[:2] == (_PREFIX + "service.firmware.v1", _PREFIX + "domain.firmware"):
            version = _text(state.get("versionCurrent"))
            if _FIRMWARE_VERSION.fullmatch(version):
                if service_types[2] == _PREFIX + "device.appliance":
                    reports["firmware"] = reading("firmware", f"{device_name} Firmware", version)
                elif service_types[2] == _PREFIX + "device.wifi":
                    reports["wifiFirmware"] = reading("wifiFirmware", "Wi-Fi Firmware", version)
        elif service_types == (_PREFIX + "service.integer", _PREFIX + "domain.rssi", _PREFIX + "device.wifi"):
            config, value = service.get("config"), state.get("value")
            if (isinstance(config, dict) and config.get("integerUnits") == _PREFIX + "type.integerunits.dbm"
                    and type(value) is int and -128 <= value <= 0):
                reports["wifiSignal"] = reading("wifiSignal", "Wi-Fi Signal", value, "dBm")
    return [reports[key] for key in ("firmware", "wifiFirmware", "wifiSignal") if key in reports]


def _hood_value(identifier, name, service_kind, current, config):
    if service_kind == "mode":
        modes = config.get("supportedModes")
        current_mode = _mode(current, identifier)
        options = [_mode(value, identifier) for value in modes] if isinstance(modes, list) else []
        control = choices(identifier, name, options, current_mode)
        return control, current_mode.capitalize() if current_mode is not None else None
    if service_kind == "toggle":
        if type(current) is bool:
            return {"id": identifier, "label": name, "kind": "toggle", "value": current}, "On" if current else "Off"
        return None, None
    current = _number(current)
    allowed = config.get("allowedValues")
    if allowed is not None:
        values = [_number(value) for value in allowed] if isinstance(allowed, list) else []
        options = [str(value) for value in values] if values and None not in values else []
        return choices(identifier, name, options, str(current) if current is not None else None), current
    minimum, maximum = _number(config.get("minimum")), _number(config.get("maximum"))
    if minimum is None or maximum is None or not minimum < maximum:
        return None, current
    return number(identifier, name, minimum, maximum, current), current


def _number(value):
    if type(value) in (int, float) and 0 <= value <= 2**31 - 1 and int(value) == value:
        return int(value)
    return None


def _mode(value, identifier):
    if isinstance(value, str) and value.startswith(_MODE_PREFIX):
        mode = value.removeprefix(_MODE_PREFIX)
        if mode in _HOOD_MODES[identifier]:
            return mode
    return None


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""
