"""Samsung SmartThings device inventory and capability controls."""

from __future__ import annotations

import json
import math
import re
from time import monotonic
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID

from .device_settings import choices, label as setting_label, number, reading
from .plugin_alerts import PluginAuthorizationRejected


_ORIGIN = "https://api.smartthings.com"
_DEVICE_PATH = "/v1/devices"
_RESPONSE_LIMIT = 8 * 1024 * 1024
_APPLIANCES = {
    "airconditioner", "airpurifier", "airpurifyhumidifier", "clothingcaremachine", "cubefreezer",
    "cuberefrigerator", "dehumidifier", "dishwasher", "dryer", "fan", "freezer", "heatpump",
    "humidifier", "kimchirefrigerator", "microwave", "oven", "range", "refrigerator", "robotcleaner",
    "smartplug", "stove", "switch", "television", "washer", "waterheater", "waterpurifier", "winecellar",
}
_SENSORS = {
    "airqualitydetector", "battery", "environmentsensor", "genericsensor", "humiditysensor",
    "lightsensor", "multifunctionalsensor", "powermeasurementsensor", "temphumiditysensor", "tempsensor",
}
_OPERATING_STATES = (
    ("washerOperatingState", "machineState"),
    ("dryerOperatingState", "machineState"),
    ("dishwasherOperatingState", "machineState"),
    ("ovenOperatingState", "machineState"),
    ("robotCleanerOperatingState", "operatingState"),
)
_TELEMETRY = (
    ("temperatureMeasurement", "temperature"),
    ("relativeHumidityMeasurement", "humidity"),
    ("airQualitySensor", "airQuality"),
    ("powerMeter", "power"),
    ("illuminanceMeasurement", "illuminance"),
    ("battery", "battery"),
)
_SETUP = "Connect Samsung SmartThings in Room Remote Client Settings using browser sign-in or a trial token."
_PATH = re.compile(r"/v1/(?:devices(?:/[a-f0-9-]{36}/commands)?|capabilities/[a-zA-Z0-9_.-]{1,120}/[1-9][0-9]{0,2})")
_CONTROL_CAPABILITIES = {
    "switchLevel", "audioVolume", "audioMute", "mediaPlayback", "mediaInputSource", "mediaTrackControl",
    "tvChannel", "thermostatCoolingSetpoint", "thermostatHeatingSetpoint", "thermostatMode", "fanSpeed",
    "washerOperatingState", "dryerOperatingState", "dishwasherOperatingState", "robotCleanerOperatingState",
    "custom.picturemode", "custom.soundmode", "samsungvd.pictureMode", "samsungvd.soundMode",
    "samsungvd.audioInputSource", "samsungvd.mediaInputSource", "samsungvd.ambient",
    "samsungce.audioVolumeLevel", "samsungce.autoOpenDoor", "samsungce.dishwasherWashingCourse",
    "samsungce.dishwasherWashingOptions", "samsungce.powerCool", "samsungce.powerFreeze",
    "samsungce.fridgeVacationMode", "samsungce.fridgeWelcomeLighting", "samsungce.aiPreciseCooling",
}
_PRIVATE_CAPABILITIES = ("wifi", "diagnostic", "credential", "lockcode", "lockuser", "identification",
                         "healthcheck", "refresh", "disabled", "network", "devicereport", "ocf", "filetransfer",
                         "sec.", "synthetic.")


class SmartThingsError(RuntimeError):
    """An error safe to show in Room Remote Client."""


class _AuthorizationRejected(SmartThingsError, PluginAuthorizationRejected):
    pass


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class SmartThingsProvider:
    def __init__(self, token: str | Callable[[], str] | None = None) -> None:
        self._token = token.strip() if isinstance(token, str) else token
        self._definitions: dict[tuple[str, int], tuple[float, dict]] = {}

    def validate_cloud(self) -> int:
        return len(self._inventory(include_status=False))

    def discover(self) -> list[dict[str, Any]]:
        if not self._token:
            return []
        return self._inventory(include_status=True)

    def send(self, device: dict[str, Any], command: dict[str, Any]) -> None:
        if command["type"] != "power" or not device.get("capabilities", {}).get("power"):
            raise SmartThingsError("This SmartThings device does not offer that command.")
        self._send_command(device, "main", "switch", "on" if command["value"] else "off", [])

    def set_setting(self, device, setting, value):
        component, capability, command = setting.split("|")
        if command == "setActivation":
            command = "activate" if value else "deactivate"
            arguments = []
        else:
            arguments = [] if value is None else [value]
        self._send_command(device, component, capability, command, arguments)

    def _send_command(self, device, component, capability, command, arguments):
        identifier = str(UUID(device["id"].split(":", 1)[1]))
        response = self._query(f"{_ORIGIN}{_DEVICE_PATH}/{identifier}/commands", {
            "commands": [{"component": component, "capability": capability, "command": command,
                          "arguments": arguments}]
        })
        results = response.get("results")
        if not isinstance(results, list) or not results or not all(
            isinstance(row, dict) and row.get("status") in ("ACCEPTED", "COMPLETED") for row in results
        ):
            raise SmartThingsError("SmartThings did not accept the command. Check the device and its remote controls.")

    def _definition(self, capability, version):
        key = (capability, version)
        saved = self._definitions.get(key)
        now = monotonic()
        if saved and now < saved[0]:
            return saved[1]
        try:
            value = self._query(f"{_ORIGIN}/v1/capabilities/{capability}/{version}")
            expires = now + 86400
        except SmartThingsError:
            value = {}
            expires = now + 600
        self._definitions[key] = (expires, value)
        return value

    def _inventory(self, *, include_status: bool) -> list[dict[str, Any]]:
        url = _ORIGIN + _DEVICE_PATH
        if include_status:
            url += "?includeStatus=true&includeHealth=true"
        seen_urls = set()
        devices = {}
        while url:
            if url in seen_urls:
                raise SmartThingsError("SmartThings returned a repeated device page.")
            seen_urls.add(url)
            response = self._query(url)
            items = response.get("items")
            if not isinstance(items, list):
                raise SmartThingsError("SmartThings returned an unexpected device list.")
            for item in items:
                device = _device(_mapping(item), self._definition if include_status else None)
                if device is not None:
                    devices.setdefault(device["id"], device)

            next_link = _mapping(_mapping(response.get("_links")).get("next")).get("href")
            url = urljoin(url, next_link) if isinstance(next_link, str) and next_link else ""
        return sorted(devices.values(), key=lambda item: (item["name"].casefold(), item["id"]))

    def _query(self, url: str, payload=None) -> dict[str, Any]:
        token = self._token() if callable(self._token) else self._token
        if not token or any(not 33 <= ord(character) <= 126 for character in token):
            raise SmartThingsError(_SETUP)
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.netloc != "api.smartthings.com" or not _PATH.fullmatch(parts.path) or parts.fragment:
            raise SmartThingsError("SmartThings returned an invalid device page link.")

        request = Request(url, headers={"Accept": "application/json"})
        if payload is not None:
            request.data = json.dumps(payload).encode("utf-8")
            request.add_header("Content-Type", "application/json")
        request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            with build_opener(_NoRedirects()).open(request, timeout=8) as response:
                payload = response.read(_RESPONSE_LIMIT + 1)
        except HTTPError as error:
            code = error.code
            error.close()
            if code == 401:
                message = (
                    "SmartThings rejected this account authorization. Reconnect the account in Settings."
                    if callable(self._token)
                    else "SmartThings rejected this token. New personal access tokens last 24 hours."
                )
            elif code == 403:
                message = ("SmartThings denied device control. Reconnect with permission to execute device commands."
                           if parts.path.endswith("/commands") else "SmartThings denied access to this data.")
            elif code == 429:
                message = "SmartThings is rate limiting requests. Try again in a moment."
            else:
                message = f"SmartThings returned HTTP {code}."
            failure = _AuthorizationRejected if code == 401 else SmartThingsError
            raise failure(message) from None
        except (URLError, OSError):
            raise SmartThingsError("Couldn’t reach SmartThings. Check Room Remote’s internet connection.") from None

        if len(payload) > _RESPONSE_LIMIT:
            raise SmartThingsError("SmartThings returned an unusually large response.")
        try:
            result = json.loads(payload)
        except (ValueError, RecursionError):
            raise SmartThingsError("SmartThings returned an unexpected response.") from None
        if not isinstance(result, dict):
            raise SmartThingsError("SmartThings returned an unexpected response.")
        return result


def _device(item: dict[str, Any], definition=None) -> dict[str, Any] | None:
    raw_id = item.get("deviceId")
    if not isinstance(raw_id, str):
        return None
    try:
        identifier = str(UUID(raw_id))
    except ValueError:
        return None

    components = _objects(item.get("components"))
    main = next((component for component in components if component.get("id") == "main"), {})
    categories = {
        name.casefold() for entry in _objects(main.get("categories"))
        if isinstance((name := entry.get("name")), str)
    }
    capabilities = _objects(main.get("capabilities"))
    capability_ids = {entry["id"] for entry in capabilities if isinstance(entry.get("id"), str)}
    if "light" in categories:
        return None
    specific = categories & {"washer", "dryer", "dishwasher", "refrigerator", "freezer", "television",
                             "fan", "microphone", "oven", "robotcleaner"}
    machine = next((name.removesuffix("OperatingState") for name, _ in _OPERATING_STATES
                    if name in capability_ids), None)
    if specific or machine:
        category = machine or sorted(specific)[0]
        kind = "vacuum" if category.lower() == "robotcleaner" else category
    elif categories & _APPLIANCES:
        kind = "appliance"
    elif categories & _SENSORS:
        kind = "sensor"
    else:
        return None

    status = {entry["id"]: _mapping(entry.get("status")) for entry in capabilities if isinstance(entry.get("id"), str)}
    main_status = _mapping(_mapping(_mapping(item.get("status")).get("components")).get("main"))
    status.update(main_status)
    switch = _reading(status, "switch", "switch").get("value")
    is_on = switch == "on" if switch in ("on", "off") else None
    state, unit = _display_status(status, kind)
    health = _mapping(item.get("healthState")).get("state")
    if not isinstance(health, str):
        health = _mapping(item.get("health")).get("state")
    reachable = None
    if isinstance(health, str):
        if health.upper() in {"ONLINE", "HEALTHY"}:
            reachable = True
        elif health.upper() in {"OFFLINE", "UNHEALTHY"}:
            reachable = False

    readings, settings = _details(item, definition) if definition else ([], [])
    return {
        "id": f"smartthings:{identifier}",
        "name": _text(item.get("label")) or _text(item.get("name")) or "SmartThings device",
        "provider": "smartthings",
        "kind": kind,
        "room": None,
        "model": _text(item.get("deviceModel")) or None,
        "address": None,
        "capabilities": {"power": "switch" in capability_ids and kind != "sensor",
                         "brightness": False, "color": False, "temperature": None},
        "isOn": is_on,
        "brightness": None,
        "color": None,
        "kelvin": None,
        "isReachable": reachable,
        "state": state,
        "unit": unit,
        "readings": readings,
        "settings": settings,
    }


def _display_status(status: dict[str, Any], kind: str) -> tuple[str | None, str | None]:
    candidates = _TELEMETRY if kind == "sensor" else _OPERATING_STATES + _TELEMETRY
    for capability, key in candidates:
        reading = _reading(status, capability, key)
        value = reading.get("value")
        if type(value) is int or (type(value) is float and math.isfinite(value)):
            return str(value), _text(reading.get("unit")) or None
        if isinstance(value, str) and value.strip():
            return value.strip(), _text(reading.get("unit")) or None
    return None, None


def _reading(status: dict[str, Any], capability: str, field: str) -> dict[str, Any]:
    return _mapping(_mapping(status.get(capability)).get(field))


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _objects(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _details(device, definition):
    status = _mapping(_mapping(device.get("status")).get("components"))
    readings, settings = [], []
    for component in _objects(device.get("components")):
        identifier = str(component.get("id", ""))
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", identifier):
            continue
        component_status = _mapping(status.get(identifier))
        presentation = "" if identifier == "main" else f"{setting_label(_text(component.get('label')) or identifier)} · "
        for entry in _objects(component.get("capabilities")):
            capability = entry.get("id")
            version = entry.get("version", 1)
            if not isinstance(capability, str) or not isinstance(version, int):
                continue
            fields = {**_mapping(entry.get("status")), **_mapping(component_status.get(capability))}
            if not any(fragment in capability.lower() for fragment in _PRIVATE_CAPABILITIES):
                for attribute, data in fields.items():
                    if attribute.startswith(("supported", "available")):
                        continue
                    data = _mapping(data)
                    value = data.get("value")
                    if isinstance(value, dict):
                        value = value.get("value")
                    if isinstance(value, str) and not data.get("unit"):
                        value = setting_label(value) if len(value) <= 100 else value
                    item = reading(f"{identifier}|{capability}|{attribute}",
                                   presentation + setting_label(attribute), value, data.get("unit"))
                    if item:
                        readings.append(item)
            if capability not in _CONTROL_CAPABILITIES:
                continue
            metadata = definition(capability, version)
            settings.extend(_controls(identifier, capability, presentation, fields, metadata))
    return readings[:160], settings[:100]


def _controls(component, capability, prefix, fields, metadata):
    commands = _mapping(metadata.get("commands"))
    controls = []
    if "activate" in commands and "deactivate" in commands:
        current = _mapping(fields.get("activated")).get("value")
        if current in ("on", "off", "activated", "deactivated", True, False):
            controls.append({"id": f"{component}|{capability}|setActivation", "kind": "toggle",
                             "label": prefix + setting_label(capability.split(".")[-1]),
                             "value": current in ("on", "activated", True)})
    for command, details in commands.items():
        arguments = _objects(_mapping(details).get("arguments"))
        if not arguments and command in {"play", "pause", "stop", "nextTrack", "previousTrack", "goHome", "start"}:
            supported = _mapping(fields.get("supportedCommands") or fields.get("supportedOperatingStateCommands")).get("value")
            if not isinstance(supported, list) or command in supported:
                controls.append({"id": f"{component}|{capability}|{command}", "kind": "action",
                                 "label": prefix + setting_label(command), "confirm": command == "start"})
            continue
        if not command.startswith("set") or len(arguments) != 1:
            continue
        argument = arguments[0]
        attribute = command[3:4].lower() + command[4:]
        attribute_aliases = {"level": "level", "washingCourse": "washingCourse", "inputSource": "inputSource",
                             "volume": "volume", "mute": "mute", "picturemode": "pictureMode",
                             "soundmode": "soundMode"}
        attribute = attribute_aliases.get(attribute, attribute)
        data = _mapping(fields.get(attribute) or fields.get(argument.get("name")))
        current = data.get("value")
        settable = None
        if isinstance(current, dict):
            settable = current.get("settable")
            if isinstance(settable, list) and not settable:
                continue
            current = current.get("value")
        schema = _mapping(argument.get("schema"))
        setting = f"{component}|{capability}|{command}"
        name = prefix + setting_label(attribute)
        supported_names = ["supported" + attribute[0:1].upper() + attribute[1:] + "s"]
        supported_names.extend({
            "machineState": ["supportedMachineStates"], "washingCourse": ["supportedCourses"],
            "inputSource": ["supportedInputSources"], "pictureMode": ["supportedPictureModes"],
            "soundMode": ["supportedSoundModes"]
        }.get(attribute, []))
        options = [value for field in supported_names
                   if isinstance((value := _mapping(fields.get(field)).get("value")), list) and value]
        supported = options[0] if options else None
        if isinstance(settable, list):
            supported = settable if supported is None else [value for value in supported if value in settable]
        supported_list = _mapping(fields.get("supportedList")).get("value")
        if isinstance(supported_list, list) and supported_list and attribute not in supported_list and not data:
            continue
        control = None
        if schema.get("type") == "string":
            variants = schema.get("enum")
            if isinstance(supported, list):
                variants = [value for value in supported if not isinstance(variants, list) or value in variants]
            if isinstance(variants, list) and (data or supported):
                control = choices(setting, name, variants, current, confirm=attribute == "machineState")
        elif schema.get("type") == "boolean" and data:
            allowed_flags = [value for value in supported or [] if type(value) is bool]
            if supported is None or set(allowed_flags) == {False, True}:
                control = {"id": setting, "label": name, "kind": "toggle",
                           "value": current if type(current) is bool else None}
        elif schema.get("type") in {"integer", "number"} and data:
            lower, upper = schema.get("minimum"), schema.get("maximum")
            if attribute.endswith("Setpoint"):
                reported = _mapping(fields.get(attribute + "Range")).get("value")
                if not isinstance(reported, list) or len(reported) != 2:
                    continue
                lower, upper = reported
            if all(type(n) in (int, float) and math.isfinite(n) for n in (lower, upper)) and lower < upper:
                control = number(setting, name, lower, upper, current, unit=data.get("unit"))
        if control:
            controls.append(control)
    return controls
