"""Read-only Room Remote provider for devices in the main PETLIBRO app.

Cloud protocol reference: https://github.com/jjjonesjr33/petlibro/blob/132e68d22898467b6b7da9db46e1d8da056a0d31/docs/api-documentation.md
"""

from contextlib import closing
from hashlib import md5, sha256
from http.client import HTTPSConnection, HTTPException
import json
import os
import re
from time import monotonic

from ogar.device_settings import reading
from ogar.provider_plugins import PluginConfigurationError, PluginField, ProviderPlugin


_HOST = "api.us.petlibro.com"
_POLL_SECONDS = 60
_MAX_RESPONSE = 1024 * 1024
_RECONNECT = "The PETLIBRO session expired. Reconnect it in Plugins."
_UNAVAILABLE = "PETLIBRO did not return device data. Check the PETLIBRO app and try again."
_SERIAL = re.compile(r"[A-Za-z0-9_-]{1,100}")
_TOKEN = re.compile(r"[!-~]{1,4096}")
_MODELS = {
    "PLAF103": ("petfeeder", "Granary Smart Feeder"),
    "PLAF107": ("petfeeder", "Space Smart Feeder"),
    "PLAF108": ("petfeeder", "Air Smart Feeder"),
    "PLAF109": ("petfeeder", "Polar Wet Food Feeder"),
    "PLAF203": ("petfeeder", "Granary Smart Camera Feeder"),
    "PLAF205": ("petfeeder", "Granary 2 Vision"),
    "PLAF301": ("petfeeder", "One RFID Smart Feeder"),
    "PLWF105": ("petfountain", "Dockstream Smart Fountain"),
    "PLWF106": ("petfountain", "Dockstream 2 Smart Fountain"),
    "PLWF116": ("petfountain", "Dockstream 2 Smart Cordless Fountain"),
    "PLWF305": ("petfountain", "Dockstream Smart RFID Fountain"),
    "PLLB001": ("litterbox", "Luma Smart Litter Box"),
}
_KNOWN_NAMES = {name: code for code, (_, name) in _MODELS.items()}
_KNOWN_NAMES["Granary 2 Vision Duo"] = "PLAF205"


class _Unavailable(PluginConfigurationError):
    pass


class _SessionExpired(PluginConfigurationError):
    pass


class _RequestRejected(PluginConfigurationError):
    pass


def _normalize(fields):
    email = fields["email"]
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise PluginConfigurationError("Enter the email address you use in the PETLIBRO app.")
    return fields


def _valid_token(value):
    return isinstance(value, str) and _TOKEN.fullmatch(value) is not None


def _text(value):
    if isinstance(value, str):
        value = value.strip()
        if 1 <= len(value) <= 120 and value.isprintable():
            return value
    return None


def _number(value, minimum, maximum):
    if type(value) in (int, float) and minimum <= value <= maximum:
        return value
    return None


def _food_supply(device, details):
    mode = details.get("bowlMode")
    dual = isinstance(mode, str) and mode not in ("", "SINGLE_BOWL")
    if device["modelCode"] == "PLAF205" and (dual or (mode is None and device["model"] == "Granary 2 Vision Duo")):
        left = details.get("leftWarehouseSurplusGrain")
        right = details.get("rightWarehouseSurplusGrain")
        if left is False or right is False:
            return "Low"
        if left is True and right is True:
            return "Available"
    available = details.get("surplusGrain")
    if available is False:
        return "Low"
    if available is True:
        return "Available"
    return None


def _row(device, details=None, water_today=None, *, unavailable_status=None):
    details = details or {}
    online = _online(device, details)
    if unavailable_status:
        online = None
        status = unavailable_status
    elif online is False:
        status = "Offline"
    else:
        activity = {"IDLE": "Idle", "RUNNING": "Running", "CLEANING": "Cleaning"}
        running = _text(details.get("runningState"))
        status = activity.get(running, "Online" if online is True else "Status unknown")

    kind = device["kind"]
    readings = [reading("status", "Status", status)]
    if online is not False and not unavailable_status:
        readings.append(reading("wifi", "Wi-Fi signal", _number(details.get("wifiRssi"), -127, -1), "dBm"))
        cordless_fountain = device["modelCode"] == "PLWF116"
        if kind == "petfeeder" or cordless_fountain:
            battery = _number(details.get("electricQuantity"), 0, 100)
            # Require evidence of a battery when zero could be a placeholder.
            has_battery = cordless_fountain or details.get("powerType") == 2 or details.get("enableBatteryPercent") is True
            if battery is not None and (battery > 0 or has_battery):
                readings.append(reading("battery", "Battery", battery, "%"))
        if kind == "petfeeder":
            readings.append(reading("foodSupply", "Food supply", _food_supply(device, details)))
        if kind == "petfountain":
            readings.extend((reading("waterLevel", "Water level", _number(details.get("weightPercent"), 0, 100), "%"),
                             reading("filterDays", "Filter life", _number(details.get("remainingReplacementDays"), 0, 3650), "days"),
                             reading("waterToday", "Water drunk today", water_today, "mL")))
        if kind == "litterbox":
            full = details.get("rubbishFullState")
            if type(full) is bool:
                readings.append(reading("wasteDrawer", "Waste drawer", "Full" if full else "Not full"))
            readings.append(reading("litterLevel", "Litter level", _number(details.get("weightPercent"), 0, 100), "%"))

    return {"id": device["id"], "name": device["name"], "kind": kind, "model": device["model"],
            "brand": "PETLIBRO", "state": status, "isReachable": online,
            "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
            "readings": [item for item in readings if item is not None]}


def _online(device, details):
    online = details.get("online")
    if type(online) is bool:
        return online
    return device["online"]


class PetlibroProvider:
    def __init__(self, configuration):
        self._credentials = None
        self._token = configuration.get("token")
        if self._token is not None:
            if not _valid_token(self._token):
                raise PluginConfigurationError(_RECONNECT)
        else:
            self._credentials = _normalize(configuration)
        self._timezone = os.environ.get("OGAR_TIMEZONE", "America/Chicago")
        self._devices = []
        self._rows = []
        self._refresh_after = 0
        self.discovery_warning = None

    def validate_connection(self):
        if self._credentials is not None:
            self._sign_in()
        if self._token is None:
            raise _SessionExpired(_RECONNECT)
        self._devices = self._inventory()
        if not self._devices:
            raise PluginConfigurationError("PETLIBRO returned no supported devices. Add or accept a shared device in the PETLIBRO app.")
        return len(self._devices)

    def configuration_for_storage(self):
        if self._token is None:
            raise _SessionExpired(_RECONNECT)
        return {"token": self._token}

    def discover(self):
        if monotonic() < self._refresh_after:
            return self._rows
        self.discovery_warning = None
        try:
            if self._token is None:
                raise _SessionExpired(_RECONNECT)
            self._devices = self._inventory()
            self._rows = self._read_devices()
        except _SessionExpired:
            self._token = None
            self.discovery_warning = _RECONNECT
            self._rows = [_row(device, unavailable_status="Reconnect required") for device in self._devices]
        except PluginConfigurationError:
            self.discovery_warning = _UNAVAILABLE
            self._rows = [_row(device, unavailable_status="Status unavailable") for device in self._devices]
        self._refresh_after = monotonic() + _POLL_SECONDS
        return self._rows

    def _sign_in(self):
        # PETLIBRO expects an MD5 digest over TLS as part of the app's sign-in protocol.
        password = md5(self._credentials["password"].encode("utf-8"), usedforsecurity=False).hexdigest()
        response = self._post("/member/auth/login", {
            "appId": 1, "appSn": "c35772530d1041699c87fe62348507a8", "country": "US",
            "email": self._credentials["email"], "password": password, "phoneBrand": "",
            "phoneSystemVersion": "", "timezone": self._timezone, "thirdId": None, "type": None,
        })
        token = response.get("token") if isinstance(response, dict) else None
        if not _valid_token(token):
            raise PluginConfigurationError("PETLIBRO did not return a usable sign-in session.")
        self._token = token
        self._credentials = None

    def _inventory(self):
        payload = self._post("/device/device/list", {})
        if not isinstance(payload, list):
            raise _Unavailable(_UNAVAILABLE)
        devices = {}
        for item in payload:
            if not isinstance(item, dict):
                continue
            serial = item.get("deviceSn")
            if not isinstance(serial, str) or not _SERIAL.fullmatch(serial) or serial in devices:
                continue
            product_name = _text(item.get("productName"))
            product_code = _text(item.get("productIdentifier"))
            model_code = _KNOWN_NAMES.get(product_name) or (product_code.upper() if product_code else None)
            known = _MODELS.get(model_code)
            if known is None:
                continue
            kind, model_name = known
            if product_name in _KNOWN_NAMES:
                model_name = product_name
            online = item.get("online")
            devices[serial] = {"serial": serial, "id": "petlibro:" + sha256(serial.encode("ascii")).hexdigest()[:24],
                               "name": _text(item.get("name")) or model_name, "kind": kind,
                               "model": model_name, "modelCode": model_code,
                               "online": online if type(online) is bool else None}
        return list(devices.values())

    def _read_devices(self):
        rows = []
        for device in self._devices:
            serial = device["serial"]
            payload = {"id": serial, "deviceSn": serial}
            try:
                details = self._post("/device/device/realInfo", payload)
            except (_RequestRejected, _Unavailable):
                details = {}
            if not isinstance(details, dict):
                details = {}

            water_today = None
            if (device["kind"] == "petfountain" and device["modelCode"] != "PLWF305"
                    and _online(device, details) is not False):
                try:
                    water = self._post("/data/deviceDrinkWater/todayDrinkData", payload)
                except (_RequestRejected, _Unavailable):
                    water = None
                if isinstance(water, dict):
                    water_today = _number(water.get("todayTotalMl"), 0, 100_000)
            rows.append(_row(device, details, water_today))
        return rows

    def _post(self, path, payload):
        headers = {"Content-Type": "application/json", "source": "ANDROID", "language": "EN",
                   "timezone": self._timezone, "version": "1.3.45"}
        if self._token is not None:
            headers["token"] = self._token
        try:
            # HTTPSConnection verifies TLS and does not follow redirects.
            with closing(HTTPSConnection(_HOST, timeout=5)) as connection:
                connection.request("POST", path, json.dumps(payload).encode("utf-8"), headers)
                with connection.getresponse() as response:
                    if response.status == 401:
                        if self._token is not None:
                            raise _SessionExpired(_RECONNECT)
                        raise _RequestRejected("PETLIBRO rejected the email address or password.")
                    if response.status != 200:
                        raise _Unavailable(_UNAVAILABLE)
                    body = response.read(_MAX_RESPONSE + 1)
            if len(body) > _MAX_RESPONSE:
                raise _Unavailable(_UNAVAILABLE)
            result = json.loads(body)
        except (OSError, HTTPException, ValueError, RecursionError):
            raise _Unavailable(_UNAVAILABLE) from None
        if not isinstance(result, dict) or type(result.get("code")) is not int:
            raise _Unavailable(_UNAVAILABLE)
        code = result["code"]
        if code == 0:
            return result.get("data")
        if code == 1009 and self._token is not None:
            raise _SessionExpired(_RECONNECT)
        if path == "/member/auth/login" and code == 1102:
            raise _RequestRejected("PETLIBRO rejected the email address or password.")
        raise _RequestRejected("PETLIBRO rejected the request. Check access in the PETLIBRO app.")


ROOM_REMOTE_PLUGIN = ProviderPlugin(
    id="petlibro", name="PETLIBRO", category="Pet Care", connection="cloud",
    fields=(
        PluginField("email", "PETLIBRO email", hint="Use a separate PETLIBRO account with shared devices to keep the owner’s phone signed in."),
        PluginField("password", "PETLIBRO password", type="secret"),
    ),
    factory=PetlibroProvider, normalize=_normalize, storage_fields=("token",),
    description="View status from compatible feeders, fountains, and Luma litter boxes in the main PETLIBRO app. Uses the U.S. cloud endpoint.",
)
