"""Read supported appliances and statuses through LG's ThinQ Connect API."""

from __future__ import annotations

from base64 import urlsafe_b64encode
from copy import deepcopy
import json
import math
from time import monotonic
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

from .device_settings import choices, label as setting_label, number, reading
from .plugin_alerts import PluginAuthorizationRejected


# LG ThinQ Connect's public service key and routing table, from the official
# https://github.com/thinq-connect/pythinqconnect SDK. The account PAT is separate.
_API_KEY = "v6GFvkweNo7DK7yD3ylIZ9w52aKBU0eJ7wLXkSR3"
_REGIONS = {
    "aic": "AG AR AW BB BO BR BS BZ CA CL CO CR CU DM DO EC GD GT GY HN HT JM KN LC MX NI PA PE PR PY SR SV TT US UY VC VE",
    "kic": "AU BD CN HK ID IN JP KH KR LA LK MM MY NP NZ PH SG TH TW VN",
    "eic": (
        "AE AF AL AM AO AT AZ BA BE BF BG BH BJ BY CD CF CG CH CI CM CV CY CZ DE DJ DK DZ EE EG ES ET FI FR GA GB GE "
        "GH GM GN GQ GR HR HU IE IL IQ IR IS IT JO KE KG KW KZ LB LR LT LU LV LY MA MD ME MK ML MR MT MU MW NE "
        "NG NL NO OM PK PL PS PT QA RO RS RU RW SA SD SE SI SK SL SN SO ST SY TD TG TN TR TZ UA UG UZ XK YE ZA ZM"
    ),
}
_COUNTRIES = {country: region for region, countries in _REGIONS.items() for country in countries.split()}
_REFRESH_INTERVAL = 300
_RATE_LIMIT_MESSAGE = "LG ThinQ is limiting requests. Try again later."


class LGThinQError(RuntimeError):
    def __init__(self, message: str, *, offline: bool = False, retry_after: int = 0):
        super().__init__(message)
        self.offline = offline
        self.retry_after = retry_after


class _AuthorizationRejected(LGThinQError, PluginAuthorizationRejected):
    pass


class LGThinQProvider:
    def __init__(self, token: str | None = None, country: str | None = "US", *, client_id: str | None = None):
        self._token = token.strip() if isinstance(token, str) else None
        self._country = (country or "US").strip().upper()
        self._region = _COUNTRIES.get(self._country)
        if self._region is None:
            raise ValueError("Enter a country code supported by LG ThinQ Connect.")
        try:
            self._client_id = str(UUID(client_id)) if client_id is not None else str(uuid4())
        except (ValueError, AttributeError) as error:
            raise ValueError("The Room Remote LG ThinQ client ID is invalid.") from error
        self.discovery_warning: str | None = None
        self._cached_inventory: list[dict] | None = None
        self._valid_until = 0.0
        self._blocked_until = 0.0
        self._validated_devices: tuple[float, list[dict]] | None = None
        self._profiles: dict[str, tuple[float, object]] = {}

    def validate_cloud(self) -> int:
        devices = self._device_list()
        self._validated_devices = (monotonic() + _REFRESH_INTERVAL, devices)
        return len(devices)

    def discover(self) -> list[dict]:
        if not self._token:
            return []
        now = monotonic()
        if now < self._blocked_until:
            if self._cached_inventory is None:
                raise LGThinQError(_RATE_LIMIT_MESSAGE)
            return deepcopy(self._cached_inventory)
        if now < self._valid_until:
            return deepcopy(self._cached_inventory)

        self.discovery_warning = None
        validated, self._validated_devices = self._validated_devices, None
        try:
            devices = validated[1] if validated is not None and now < validated[0] else self._device_list()
        except LGThinQError as error:
            if error.retry_after:
                self._blocked_until = monotonic() + error.retry_after
                if self._cached_inventory is not None:
                    self.discovery_warning = _RATE_LIMIT_MESSAGE
                    return deepcopy(self._cached_inventory)
            raise

        inventory = [_appliance(identifier, device) for device in devices if (identifier := _text(device.get("deviceId")))]
        missing = 0
        for appliance in inventory:
            identifier = quote(appliance["id"][3:], safe="")
            try:
                status = self._request(f"devices/{identifier}/state")
            except LGThinQError as error:
                if error.offline:
                    appliance["isReachable"] = False
                elif error.retry_after:
                    self._blocked_until = monotonic() + error.retry_after
                    self.discovery_warning = _RATE_LIMIT_MESSAGE
                    break
                else:
                    missing += 1
                continue

            if isinstance(status, (dict, list)):
                appliance["isReachable"] = True
                appliance["state"], appliance["unit"] = _status_label(status)
                profile = self._profiles.get(identifier)
                if not profile or now >= profile[0]:
                    try:
                        profile = (now + 86400, self._request(f"devices/{identifier}/profile"))
                        self._profiles[identifier] = profile
                    except LGThinQError:
                        profile = (now + 900, None)
                        self._profiles[identifier] = profile
                appliance["readings"], appliance["settings"] = _device_controls(status, profile[1])
            else:
                missing += 1

        if missing and self.discovery_warning is None:
            self.discovery_warning = (
                f"LG ThinQ status was unavailable for {missing} of {len(inventory)} appliances. "
                "Check the token’s permission to view all device statuses."
            )
        self._cached_inventory = inventory
        self._valid_until = monotonic() + _REFRESH_INTERVAL
        return deepcopy(inventory)

    def send(self, device: dict, command: dict) -> None:
        raise LGThinQError("Use the device’s ThinQ controls to change this setting.")

    def set_setting(self, device, setting, value):
        location, resource, prop = setting.split(":", 2)
        identifier = quote(device["id"][3:], safe="")
        payload = {resource: {prop: value}}
        if location:
            payload["location"] = {"locationName": location}
        self._request(f"devices/{identifier}/control", payload=payload)
        self._valid_until = 0

    def _device_list(self) -> list[dict]:
        response = self._request("devices")
        if not isinstance(response, list):
            raise LGThinQError("LG ThinQ returned an unexpected appliance list.")
        unique = {}
        for device in response:
            if isinstance(device, dict) and (identifier := _text(device.get("deviceId"))):
                unique[identifier] = device
        return list(unique.values())

    def _request(self, endpoint: str, *, payload=None) -> object:
        token = self._token
        if not token or not all(33 <= ord(character) <= 126 for character in token):
            raise LGThinQError("Provide a valid LG ThinQ personal access token.")
        request = Request(f"https://api-{self._region}.lgthinq.com/{endpoint}", headers={
            "Accept": "application/json",
            "X-Country": self._country,
            "X-Message-Id": urlsafe_b64encode(uuid4().bytes).rstrip(b"=").decode("ascii"),
            "X-Client-Id": self._client_id,
            "X-Service-Phase": "OP",
        })
        request.add_unredirected_header("Authorization", f"Bearer {token}")
        request.add_unredirected_header("X-Api-Key", _API_KEY)
        if payload is not None:
            request.data = json.dumps(payload).encode("utf-8")
            request.add_header("Content-Type", "application/json")
            request.add_header("X-Conditional-Control", "true")
        try:
            with urlopen(request, timeout=10) as response:
                payload = json.load(response)
        except HTTPError as error:
            with error:
                try:
                    payload = json.load(error)
                except (ValueError, OSError, RecursionError):
                    payload = {}
                raise self._error(payload, error.code, error.headers.get("Retry-After") if error.headers else None) from error
        except (URLError, OSError) as error:
            raise LGThinQError("Couldn’t connect to LG ThinQ. Check Room Remote’s internet connection.") from error
        except (ValueError, RecursionError) as error:
            raise LGThinQError("LG ThinQ returned an unexpected response.") from error

        if not isinstance(payload, dict):
            raise LGThinQError("LG ThinQ returned an unexpected response.")
        if payload.get("error"):
            raise self._error(payload)
        if "response" not in payload and not endpoint.endswith("/control"):
            raise LGThinQError("LG ThinQ returned an unexpected response.")
        return payload.get("response")

    @staticmethod
    def _error(payload: object, status: int | None = None, retry: str | None = None) -> LGThinQError:
        error = payload.get("error") if isinstance(payload, dict) else None
        code = str(error.get("code")) if isinstance(error, dict) else ""
        if code == "1306" or status == 429:
            delay = int(retry) if retry and retry.isdecimal() and len(retry) < 9 else _REFRESH_INTERVAL
            return LGThinQError(_RATE_LIMIT_MESSAGE, retry_after=max(delay, _REFRESH_INTERVAL))
        if status == 401:
            return _AuthorizationRejected("LG ThinQ rejected the personal access token.")
        if code in {"1103", "1218", "1302"}:
            return LGThinQError("LG ThinQ rejected the personal access token.")
        if code in {"1307", "1310"}:
            return LGThinQError("Check that the selected country matches your LG ThinQ account.")
        if code in {"1305", "1308", "1309"} or status == 403:
            return LGThinQError("The LG ThinQ token does not have permission for this request.")
        if code == "1222":
            return LGThinQError("The LG ThinQ appliance is offline.", offline=True)
        return LGThinQError("LG ThinQ could not complete the request.")


def _text(value: object) -> str | None:
    return value.strip() if isinstance(value, str) and value.strip() else None


def _appliance(identifier: str, device: dict) -> dict:
    info = device.get("deviceInfo")
    info = info if isinstance(info, dict) else {}
    appliance_type = _text(info.get("deviceType")) or "appliance"
    label = appliance_type.removeprefix("DEVICE_").replace("_", " ").capitalize()
    name = _text(info.get("alias")) or label or "LG appliance"
    return {
        "id": f"lg:{identifier}",
        "name": name,
        "kind": {"dish washer": "dishwasher", "wash tower": "washer", "wash combo": "washer"}.get(
            label.lower(), label.lower().replace(" ", "")
        ),
        "room": None,
        "model": _text(info.get("modelName")),
        "address": None,
        "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
        "isOn": None,
        "brightness": None,
        "color": None,
        "kelvin": None,
        "isReachable": None,
        "state": None,
        "unit": None,
    }


def _resources(status: dict | list, name: str):
    records = status if isinstance(status, list) else [status]
    for record in records:
        if not isinstance(record, dict):
            continue
        section = record.get(name)
        if isinstance(section, dict):
            yield section
        elif isinstance(section, list):
            yield from (item for item in section if isinstance(item, dict))


def _status_label(status: dict | list) -> tuple[str | None, str | None]:
    def readable(value: str) -> str:
        return {"POWER_ON": "On", "POWER_OFF": "Off"}.get(value, value.replace("_", " ").capitalize())

    for section in _resources(status, "runState"):
        if (value := _text(section.get("currentState"))) is not None:
            return readable(value), None

    doors = {section.get("doorState") for section in _resources(status, "doorStatus")
             if isinstance(section.get("doorState"), str)}
    if doors & {"OPEN", "OPENED"}:
        return "Door open", None
    if doors & {"CLOSE", "CLOSED"}:
        return "Door closed", None

    for section in _resources(status, "temperatureInUnits"):
        fahrenheit = section.get("unit") in ("F", "FAHRENHEIT")
        for unit in ("FC" if fahrenheit else "CF"):
            value = section.get(f"currentTemperature{unit}")
            if type(value) in (int, float) and math.isfinite(value):
                return f"{value:g}", f"°{unit}"

    for section in _resources(status, "operation"):
        for key, field in section.items():
            if key.casefold().endswith("operationmode") and (value := _text(field)):
                return readable(value), None

    return None, None


def _blocks(value):
    records = value if isinstance(value, list) else [value]
    for record in records:
        if not isinstance(record, dict):
            continue
        location = record.get("location")
        location = location.get("locationName", "") if isinstance(location, dict) else ""
        for resource, fields in record.items():
            if resource != "location" and isinstance(fields, dict):
                yield location, resource, fields


def _device_controls(status, profile):
    values = {(location, resource, prop): value
              for location, resource, fields in _blocks(status)
              for prop, value in fields.items()}
    readings = []
    for (location, resource, prop), value in values.items():
        if isinstance(value, str):
            value = setting_label(value)
        name = setting_label(prop)
        if location and location != "MAIN":
            name = f"{setting_label(location)} · {name}"
        item = reading(f"{location}:{resource}:{prop}", name, value)
        if item:
            readings.append(item)
    settings = []
    if not isinstance(profile, dict):
        return readings, settings
    for location, resource, fields in _blocks(profile.get("property")):
        if resource not in {"operation", "timer", "temperatureInUnits", "temperature", "mode",
                            "airFlow", "power", "display", "light", "sound", "humidity", "waterFilter"}:
            continue
        for prop, spec in fields.items():
            if not isinstance(spec, dict) or "w" not in (spec.get("mode") or []):
                continue
            variants = spec.get("value") or {}
            limits = variants.get("w") if isinstance(variants, dict) else None
            identifier = f"{location}:{resource}:{prop}"
            name = setting_label(prop)
            if location and location != "MAIN":
                name = f"{setting_label(location)} · {name}"
            current = values.get((location, resource, prop))
            option = None
            if spec.get("type") == "enum" and isinstance(limits, list):
                if resource == "operation":
                    remote = values.get((location, "remoteControlEnable", "remoteControlEnabled"))
                    limits = [item for item in limits if item != "START" or remote is True]
                    name = "Cycle command" if not location or location == "MAIN" else f"{location} cycle command"
                option = choices(identifier, name, limits, current, confirm=resource == "operation")
            elif spec.get("type") == "boolean" and limits == [False, True]:
                option = {"id": identifier, "label": name, "kind": "toggle", "value": current}
            elif spec.get("type") == "range" and isinstance(limits, dict) and not limits.get("except"):
                lower, upper, step = limits.get("min"), limits.get("max"), limits.get("step") or 1
                if all(type(n) in (int, float) and math.isfinite(n) for n in (lower, upper, step)) and lower < upper and step > 0:
                    option = number(identifier, name, lower, upper, current, step=step)
            if option:
                settings.append(option)
    return readings, settings
