"""Google Nest Smart Device Management through a user-owned Device Access project."""

from __future__ import annotations

import json
import math
import re
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID

from .device_settings import PartialSettingError, choices, number, reading
from .plugin_alerts import PluginAuthorizationRejected


_ORIGIN = "https://smartdevicemanagement.googleapis.com/v1"
_DEVICE = re.compile(r"[a-zA-Z0-9_-]{1,220}")
_PREFIX = "sdm.devices.traits."
_COMMAND_PREFIX = "sdm.devices.commands."
_SETPOINTS = frozenset({"heatCelsius", "coolCelsius", "rangeHeatCelsius", "rangeCoolCelsius"})
_SETPOINT_COMMANDS = {
    "HEAT": ("SetHeat", ("heatCelsius",)),
    "COOL": ("SetCool", ("coolCelsius",)),
    "HEATCOOL": ("SetRange", ("heatCelsius", "coolCelsius")),
}


class NestError(RuntimeError):
    """An error safe for Room Remote Client."""


class _AuthorizationRejected(NestError, PluginAuthorizationRejected):
    pass


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


def project_id(value):
    try:
        return str(UUID(value))
    except (TypeError, ValueError, AttributeError):
        raise ValueError("Enter the Project ID from the Google Nest Device Access Console.") from None


class NestProvider:
    def __init__(self, token=None, project=None):
        self._token = token
        self._project = project_id(project) if token else None

    def validate_cloud(self):
        if not self._token:
            raise NestError("Connect Google Nest to your Device Access project first.")
        return len(self.discover())

    def discover(self):
        if not self._token:
            return []
        rows = {}
        page = ""
        seen = set()
        while page not in seen:
            seen.add(page)
            path = "devices" + ("?" + urlencode({"pageToken": page}) if page else "")
            response = self._request(path)
            devices = response.get("devices", [])
            if not isinstance(devices, list):
                raise NestError("Google Nest returned an unexpected device list.")
            for device in devices:
                if isinstance(device, dict) and (row := _row(device, self._project)):
                    rows[row["id"]] = row
            page = response.get("nextPageToken")
            if not isinstance(page, str) or not page:
                return list(rows.values())
        raise NestError("Google Nest returned a repeated device page.")

    def send(self, device, command):
        raise NestError("Use the thermostat’s controls to change its settings.")

    def set_setting(self, device, setting, value):
        identifier = _device_id(device)
        if setting == "mode":
            command, parameters = "ThermostatMode.SetMode", {"mode": value}
        elif setting == "fan":
            command, parameters = "Fan.SetTimer", {"timerMode": value}
            if value == "ON":
                parameters["duration"] = "900s"
        elif setting in {"heatCelsius", "coolCelsius"}:
            field = "heatCelsius" if setting == "heatCelsius" else "coolCelsius"
            command = "ThermostatTemperatureSetpoint.SetHeat" if field == "heatCelsius" else "ThermostatTemperatureSetpoint.SetCool"
            parameters = {field: value}
        elif setting in {"rangeHeatCelsius", "rangeCoolCelsius"}:
            current = {control["id"]: control.get("value") for control in device.get("settings", [])}
            heat = value if setting == "rangeHeatCelsius" else current.get("rangeHeatCelsius")
            cool = value if setting == "rangeCoolCelsius" else current.get("rangeCoolCelsius")
            if type(heat) not in (int, float) or type(cool) not in (int, float) or heat >= cool:
                raise NestError("Set a heating temperature below the cooling temperature.")
            command, parameters = "ThermostatTemperatureSetpoint.SetRange", {"heatCelsius": heat, "coolCelsius": cool}
        else:
            raise NestError("This Nest device does not offer that setting.")
        self._command(identifier, command, parameters)
        if setting == "mode":
            return self._after_mode_change(device, identifier, value)

    def set_mode_with_setpoints(self, device, mode, setpoints):
        identifier = _device_id(device)
        if any(item["id"] == "eco" and item["value"] == "MANUAL_ECO" for item in device.get("readings", [])):
            raise NestError("Turn off manual Eco on your Nest thermostat before setting target temperatures.")
        command, fields = _SETPOINT_COMMANDS.get(mode, (None, ()))
        if (command is None or not isinstance(setpoints, dict) or set(setpoints) != set(fields)
                or any(type(value) not in (int, float) or not 9 <= value <= 32 for value in setpoints.values())):
            raise NestError("Choose target temperatures from 9 to 32 °C for the selected Nest mode.")
        if mode == "HEATCOOL" and setpoints["heatCelsius"] >= setpoints["coolCelsius"]:
            raise NestError("Set a heating temperature below the cooling temperature.")

        # The cached mode may predate a change at the thermostat.
        self._command(identifier, "ThermostatMode.SetMode", {"mode": mode})
        updated = _with_mode(device, mode)
        try:
            self._command(identifier, f"ThermostatTemperatureSetpoint.{command}", setpoints)
        except NestError as error:
            message = f"Nest accepted {mode} mode and could not set the target temperature. {error}"
            raise PartialSettingError(message, updated) from error

        return {**updated, "settings": [*updated["settings"], *_setpoint_controls(mode, setpoints)]}

    def _command(self, identifier, command, parameters):
        self._request(f"devices/{identifier}:executeCommand",
                      {"command": _COMMAND_PREFIX + command, "params": parameters})

    def _after_mode_change(self, device, identifier, mode):
        try:
            result = self._request(f"devices/{identifier}", timeout=3)
        except NestError:
            result = {}
        updated = _row(result, self._project)
        if updated and updated["id"] == device["id"]:
            if any(setting["id"] == "mode" and setting["value"] == mode for setting in updated["settings"]):
                return updated

        # The command succeeded. During a vendor read delay or outage the old mode's targets must not remain actionable.
        return _with_mode(device, mode)

    def _request(self, path, payload=None, *, timeout=10):
        token = self._token() if callable(self._token) else self._token
        if not isinstance(token, str) or not token or any(not 33 <= ord(c) <= 126 for c in token):
            raise NestError("Google Nest authorization is missing. Reconnect it in Settings.")
        request = Request(f"{_ORIGIN}/enterprises/{self._project}/{path}", headers={"Accept": "application/json"})
        request.add_unredirected_header("Authorization", f"Bearer {token}")
        if payload is not None:
            request.add_header("Content-Type", "application/json")
            request.data = json.dumps(payload).encode("utf-8")
        try:
            with build_opener(_NoRedirects()).open(request, timeout=timeout) as response:
                content = response.read(4_194_305)
        except HTTPError as error:
            status = error.code
            error.close()
            messages = {
                400: "Google Nest rejected that setting for the device’s current mode.",
                401: "Google Nest authorization expired. Reconnect it in Settings.",
                403: "Google Nest denied access. Check the Device Access project and allowed devices.",
                404: "Google Nest could not find that device or Device Access project.",
                429: "Google Nest is rate limiting requests. Try again shortly.",
            }
            failure = _AuthorizationRejected if status == 401 else NestError
            raise failure(messages.get(status, f"Google Nest returned HTTP {status}.")) from None
        except (URLError, OSError):
            raise NestError("Could not reach the Google Nest Device Access API.") from None
        try:
            data = json.loads(content) if len(content) <= 4_194_304 else None
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            raise NestError("Google Nest returned an unexpected response.")
        return data


def _device_id(device):
    identifier = device["id"].removeprefix("nest:")
    if not _DEVICE.fullmatch(identifier):
        raise NestError("Google Nest device identifier is invalid.")
    return identifier


def _with_mode(device, mode):
    settings = [{**control, "value": mode} if control["id"] == "mode" else control
                for control in device.get("settings", []) if control["id"] not in _SETPOINTS]
    readings = [item for item in device.get("readings", []) if item["id"] not in {"mode", "hvac"}]
    return {**device, "settings": settings, "readings": [*readings, reading("mode", "Mode", mode)], "state": mode}


def _setpoint_controls(mode, values):
    if not isinstance(mode, str):
        return
    _, fields = _SETPOINT_COMMANDS.get(mode, (None, ()))
    for field in fields:
        value = values.get(field)
        if type(value) in (int, float):
            setting = f"range{field[0].upper()}{field[1:]}" if mode == "HEATCOOL" else field
            title = "Heating setpoint" if field == "heatCelsius" else "Cooling setpoint"
            yield number(setting, title, 9, 32, value, unit="°C", step=0.5)


def _row(item, project):
    full_name = item.get("name", "")
    prefix = f"enterprises/{project}/devices/"
    if not isinstance(full_name, str) or not full_name.startswith(prefix):
        return None
    identifier = full_name.removeprefix(prefix)
    if not _DEVICE.fullmatch(identifier) or len(f"nest:{identifier}") > 250:
        return None
    kind = {
        "sdm.devices.types.THERMOSTAT": "thermostat", "sdm.devices.types.CAMERA": "camera",
        "sdm.devices.types.DOORBELL": "doorbell", "sdm.devices.types.DISPLAY": "display",
    }.get(item.get("type"))
    if not kind:
        return None
    traits = item.get("traits")
    if not isinstance(traits, dict):
        traits = {}

    def state(trait, field):
        data = traits.get(_PREFIX + trait)
        return data.get(field) if isinstance(data, dict) else None

    relations = item.get("parentRelations")
    if not isinstance(relations, list):
        relations = []
    room = next((row.get("displayName") for row in relations if isinstance(row, dict) and row.get("displayName")), None)
    network = state("Connectivity", "status")
    mode = state("ThermostatMode", "mode")
    hvac = state("ThermostatHvac", "status")
    temperature = state("Temperature", "ambientTemperatureCelsius")
    humidity = state("Humidity", "ambientHumidityPercent")
    fan = state("Fan", "timerMode")
    eco = state("ThermostatEco", "mode")
    readings = [
        reading("temperature", "Indoor temperature", round(temperature, 1), "°C")
        if type(temperature) in (int, float) and math.isfinite(temperature) else None,
        reading("humidity", "Humidity", humidity, "%"),
        reading("hvac", "Heating and cooling", hvac),
        reading("mode", "Mode", mode),
        reading("eco", "Eco mode", eco),
        reading("fan", "Fan timer", fan),
    ]
    settings = []
    modes = state("ThermostatMode", "availableModes")
    if isinstance(modes, list):
        settings.append(choices("mode", "Thermostat mode", modes, mode))
    if fan in {"ON", "OFF"}:
        settings.append(choices("fan", "Fan timer (15 min)", ["ON", "OFF"], fan))
    setpoints = traits.get(_PREFIX + "ThermostatTemperatureSetpoint")
    if eco != "MANUAL_ECO" and isinstance(setpoints, dict):
        settings.extend(_setpoint_controls(mode, setpoints))
    name = state("Info", "customName") or (f"{room} {kind}" if room else f"Nest {kind}")
    return {
        "id": f"nest:{identifier}", "name": name, "kind": kind, "provider": "nest", "room": room, "model": None,
        "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
        "isOn": None, "isReachable": True if network == "ONLINE" else False if network == "OFFLINE" else None,
        "state": hvac or mode or network, "unit": None,
        "readings": [row for row in readings if row], "settings": [row for row in settings if row],
        "supportsAutomationSetpoints": (kind == "thermostat" and isinstance(modes, list)
                                        and any(value in _SETPOINT_COMMANDS for value in modes if isinstance(value, str))
                                        and (isinstance(setpoints, dict) or mode == "OFF" or eco == "MANUAL_ECO")),
    }
