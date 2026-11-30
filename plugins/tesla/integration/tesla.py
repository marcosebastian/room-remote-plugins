"""Read-only Tesla Fleet vehicle and home energy inventory."""

from __future__ import annotations

from base64 import urlsafe_b64decode
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from hashlib import sha256
from http.client import HTTPException
import json
import re
from time import monotonic, time
from typing import Any
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .device_settings import reading
from .plugin_alerts import PluginAuthorizationRejected
from .vendor_oauth import OAuthAccess


TESLA_FLEET_ORIGINS = {
    "NA": "https://fleet-api.prd.na.vn.cloud.tesla.com",
    "EU": "https://fleet-api.prd.eu.vn.cloud.tesla.com",
    "CN": "https://fleet-api.prd.cn.vn.cloud.tesla.cn",
}
_RESPONSE_LIMIT = 8 * 1024 * 1024
_ENERGY_RESPONSE_LIMIT = 64 * 1024
# Room Remote's ordinary discovery loop runs every minute. Tesla bills Fleet API requests.
_INVENTORY_SECONDS = 15 * 60
_ENERGY_SECONDS = 60
_SITE_INFO_SECONDS = 12 * 60 * 60
_SITE_INFO_RETRY_SECONDS = 30 * 60
_TOKEN_MESSAGE = "Enter a Tesla Fleet OAuth user access token."
_RECONNECT_MESSAGE = "Couldn’t refresh Tesla Fleet access. Reconnect Tesla in Accounts."
_VIN = re.compile(r"[A-HJ-NPR-Z0-9]{17}", re.IGNORECASE | re.ASCII)
_ENERGY_MODELS = {
    "battery": "Powerwall",
    "powerwall": "Powerwall",
    "solar": "Solar",
    "wall_connector": "Wall Connector",
}
_VEHICLE_STATES = {"online": "Online", "asleep": "Asleep", "offline": "Offline"}
_GRID_STATES = {
    "systemgridconnected": "Grid connected", "on_grid": "Grid connected",
    "systemislanded": "Off-grid", "off_grid_intentional": "Off-grid", "off_grid_unintentional": "Off-grid",
    "systemtransitiontoisland": "Transitioning off-grid", "systemgridunstable": "Grid unstable",
}


class TeslaError(RuntimeError):
    """A Tesla Fleet error safe to display in Room Remote Client."""

    def __init__(self, message, status=None, retry_after=0):
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after


class _AuthorizationRejected(TeslaError, PluginAuthorizationRejected):
    pass


@dataclass(frozen=True)
class _EnergySample:
    until: float
    fields: dict[str, Any]
    error: tuple[str, int | None] | None = None


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class TeslaProvider:
    def __init__(
        self, credential: str | Callable[[], str] | None = None, region: str | None = "NA"
    ) -> None:
        self._token = credential.strip() if isinstance(credential, str) else ""
        self._token_source = credential if callable(credential) else None
        self._origin = TESLA_FLEET_ORIGINS.get((region or "NA").strip().upper())
        if self._origin is None:
            raise TeslaError("Choose Tesla Fleet region NA, EU, or CN.")
        self._expires_at = _token_expiry(self._token)
        self._next_read = 0.0
        self._devices: list[dict[str, Any]] = []
        self._error: str | None = None
        self._energy_ids: dict[str, str] = {}
        self._energy_samples: dict[str, _EnergySample] = {}
        self._site_info: dict[str, _EnergySample] = {}

    def validate_cloud(self) -> int:
        if not self._token and self._token_source is None:
            raise TeslaError(_TOKEN_MESSAGE)
        return len(self.discover())

    def shared_oauth_session(self, link_id: str) -> dict[str, Any]:
        source = self._token_source
        if not isinstance(source, OAuthAccess) or source.record.get("linkID") != link_id:
            raise TeslaError("The Tesla Fleet authorization changed.")
        return source.session()

    def discover(self) -> list[dict[str, Any]]:
        if not self._token and self._token_source is None:
            return []
        if self._token:
            self._checked_token()

        now = monotonic()
        if now >= self._next_read:
            self._next_read = now + _INVENTORY_SECONDS
            try:
                self._devices = self._products(self._access_token())
                self._error = None
            except TeslaError as error:
                self._next_read = max(self._next_read, monotonic() + error.retry_after)
                self._error = str(error)
                if isinstance(error, PluginAuthorizationRejected):
                    raise
        if self._error:
            raise TeslaError(self._error)
        return [self._with_energy(device) for device in self._devices]

    def refresh_energy(self, identifier: str) -> dict[str, Any]:
        """Read a single known site when explicitly requested, with no background energy polls."""
        site = self._energy_ids.get(identifier)
        device = next((row for row in self._devices if row["id"] == identifier), None)
        if not site or not device:
            raise TeslaError("This Tesla energy site is unavailable. Refresh devices and try again.", 404)
        sample = self._energy_samples.get(identifier)
        if sample and monotonic() < sample.until:
            if sample.error:
                raise TeslaError(*sample.error)
            return self._with_energy(device)

        try:
            token = self._access_token()
            payload = self._response(token, f"/api/1/energy_sites/{site}/live_status", energy=True)
            status = _energy_status(self._with_energy(device), payload)
        except TeslaError as error:
            # Retain the most recent good data and throttle both failures and successes.
            self._energy_samples[identifier] = _EnergySample(
                monotonic() + max(_ENERGY_SECONDS, error.retry_after), sample.fields if sample else {},
                (str(error), error.status),
            )
            raise
        self._energy_samples[identifier] = _EnergySample(monotonic() + _ENERGY_SECONDS, status)
        self._refresh_site_info(identifier, site, token)
        return self._with_energy(device)

    def _refresh_site_info(self, identifier, site, token):
        previous = self._site_info.get(identifier)
        if previous and monotonic() < previous.until:
            return
        try:
            result = self._response(token, f"/api/1/energy_sites/{site}/site_info", energy=True)
            fields = _energy_site_info(result)
        except TeslaError as error:
            self._site_info[identifier] = _EnergySample(
                monotonic() + max(_SITE_INFO_RETRY_SECONDS, error.retry_after), previous.fields if previous else {},
            )
        else:
            self._site_info[identifier] = _EnergySample(monotonic() + _SITE_INFO_SECONDS, fields)

    def _with_energy(self, device):
        sample = self._energy_samples.get(device["id"])
        if not sample or not sample.fields:
            return device.copy()
        metadata = self._site_info.get(device["id"])
        fields = metadata.fields if metadata else {}
        readings = list(sample.fields["readings"])
        live_ids = {item["id"] for item in readings}
        readings.extend(item for item in fields.get("readings", []) if item["id"] not in live_ids
                        and (item["id"] != "estimatedBatteryCapacity" or "batteryCapacity" not in live_ids))
        return {**device, **sample.fields, "readings": readings,
                "model": _energy_model(device["model"], sample.fields["model"], fields.get("model"))}

    def send(self, _device: dict[str, Any], _command: dict[str, Any]) -> None:
        raise TeslaError("Room Remote’s Tesla Fleet connection is read-only.")

    def _access_token(self) -> str:
        if self._token_source is None:
            return self._checked_token()
        try:
            token = self._token_source()
        except PluginAuthorizationRejected:
            raise _AuthorizationRejected(_RECONNECT_MESSAGE) from None
        except Exception:
            # The OAuth callback may raise errors that contain authentication request details.
            raise TeslaError(_RECONNECT_MESSAGE) from None
        if not isinstance(token, str) or not _valid_token(token) or _expires_soon(_token_expiry(token)):
            raise TeslaError(_RECONNECT_MESSAGE)
        return token

    def _checked_token(self):
        if not _valid_token(self._token):
            raise TeslaError(_TOKEN_MESSAGE)
        if _expires_soon(self._expires_at):
            raise TeslaError("The Tesla Fleet access token expired or is about to expire. Paste a fresh user access token.")
        return self._token

    def _response(self, token: str, path: str, *, energy=False):
        limit = _ENERGY_RESPONSE_LIMIT if energy else _RESPONSE_LIMIT
        description = "energy status" if energy else "product list"
        request = Request(
            self._origin + path,
            headers={"Accept": "application/json", "Content-Type": "application/json"},
        )
        request.add_unredirected_header("Authorization", f"Bearer {token}")
        try:
            with build_opener(_NoRedirects()).open(request, timeout=10) as response:
                payload = response.read(limit + 1)
        except HTTPError as error:
            status = error.code
            delay = _retry_seconds(error.headers.get("Retry-After", "")) if status == 429 and error.headers else 0
            error.close()
            failure = _AuthorizationRejected if status == 401 else TeslaError
            raise failure(_status_message(status, energy=energy), status, delay) from None
        except (HTTPException, OSError):
            raise TeslaError("Couldn’t reach Tesla Fleet. Check Room Remote’s internet connection.") from None

        if len(payload) > limit:
            raise TeslaError(f"Tesla Fleet returned unusually large {description} data.")
        try:
            data = json.loads(payload)
        except (ValueError, RecursionError):
            raise TeslaError(f"Tesla Fleet returned unexpected {description} data.") from None
        return data.get("response") if isinstance(data, dict) else None

    def _products(self, token: str) -> list[dict[str, Any]]:
        products = self._response(token, "/api/1/products")
        if not isinstance(products, list):
            raise TeslaError("Tesla Fleet returned an unexpected product list.")

        devices = {}
        energy_ids = {}
        for product in products:
            if isinstance(product, dict) and (device := _device(product)) is not None:
                existing = devices.setdefault(device["id"], device)
                if device["kind"] == "energy":
                    energy_ids[device["id"]] = _site_id(product.get("energy_site_id"))
                    existing["model"] = _energy_model(existing["model"], device["model"])
        self._energy_ids = energy_ids
        self._energy_samples = {key: value for key, value in self._energy_samples.items() if key in energy_ids}
        self._site_info = {key: value for key, value in self._site_info.items() if key in energy_ids}
        return sorted(devices.values(), key=lambda item: (item["name"].casefold(), item["id"]))


def _retry_seconds(value):
    if re.fullmatch(r"[0-9]{1,9}", value):
        return int(value)
    try:
        when = parsedate_to_datetime(value)
        return max(0, int(when.timestamp() - time())) if when.tzinfo else 0
    except (ValueError, TypeError, OverflowError, OSError):
        return 0


def _status_message(status: int, *, energy=False) -> str:
    if status == 401:
        return "Tesla Fleet rejected the access token. Reconnect Tesla in Accounts and check the region."
    if status == 402:
        return "Tesla Fleet requires billing to be enabled for this OAuth application."
    if status == 403:
        if energy:
            return "Tesla Fleet denied access to this site. Reconnect in Accounts and grant Energy Product Information."
        return "Tesla Fleet denied access. Check the application’s registration and the token’s vehicle or energy read permissions."
    if status == 412:
        return "Register this OAuth application with Tesla Fleet in the selected region."
    if status == 421:
        return "Tesla Fleet rejected this region. Choose the region for your Tesla account."
    if status == 429:
        if energy:
            return "Tesla Fleet is rate limiting energy requests. Wait a little and try again."
        return "Tesla Fleet is rate limiting product requests. Room Remote will retry after the next inventory interval."
    if energy and status == 408:
        return "This Tesla energy site is offline. Try refreshing again when it reconnects."
    if energy and status == 404:
        return "Tesla Fleet did not find this energy site. Verify that it is shared with the application."
    return f"Tesla Fleet returned HTTP {status}."


def _token_expiry(token: str) -> int | None:
    # The claim is a local hint for skipping an expired request. Tesla authenticates every API call.
    parts = token.split(".")
    if len(parts) != 3 or len(parts[1]) > 4096:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(urlsafe_b64decode(payload))
    except (ValueError, RecursionError):
        return None
    expires_at = claims.get("exp") if isinstance(claims, dict) else None
    return expires_at if type(expires_at) is int else None


def _valid_token(token: str) -> bool:
    return 1 <= len(token) <= 4096 and all(33 <= ord(character) <= 126 for character in token)


def _expires_soon(expiry: int | None) -> bool:
    return expiry is not None and expiry <= time() + 60


def _site_id(value):
    value = str(value) if type(value) is int else value
    return value if isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value) else None


def _energy_model(*models):
    if "Powerwall + Solar" in models or ("Solar" in models and "Powerwall" in models):
        return "Powerwall + Solar"
    if "Powerwall" in models:
        return "Powerwall"
    if "Solar" in models:
        return "Solar"
    return next((model for model in models if model), None)


def _energy_number(data, key, minimum=-10_000_000, maximum=10_000_000):
    value = data.get(key)
    return round(value, 1) if type(value) in (int, float) and minimum <= value <= maximum else None


def _kilo(value):
    return round(value / 1000, 2) if value is not None else None


def _energy_site_info(data):
    if not isinstance(data, dict):
        raise TeslaError("Tesla Fleet returned unexpected energy site information.")
    components = data.get("components")
    components = components if isinstance(components, dict) else {}
    count = data.get("battery_count")
    count = count if type(count) is int and 1 <= count <= 100 else None
    reported_capacity = _kilo(_energy_number(data, "nameplate_energy", 1)
                              or _energy_number(data, "total_pack_energy", 1))
    mode = {"autonomous": "Time-Based Control", "self_consumption": "Self-Powered",
            "backup": "Backup only"}.get(_text(data.get("default_real_mode")))
    readings = [item for item in (
        reading("batteryCount", "Powerwalls", count),
        reading("batteryCapacity", "Reported battery capacity", reported_capacity, "kWh"),
        reading("estimatedBatteryCapacity", "Estimated rated capacity", count * 13.5, "kWh")
        if count and reported_capacity is None else None,
        reading("backupReserve", "Backup reserve", _energy_number(data, "backup_reserve_percent", 0, 100), "%"),
        reading("ratedPower", "Rated site power", _kilo(_energy_number(data, "nameplate_power", 1)), "kW"),
        reading("ratedSolarPower", "Rated solar power",
                _kilo(_energy_number(data, "solar_nameplate_power", 1)), "kW"),
        reading("operationMode", "Operating mode", mode),
    ) if item]
    return {"readings": readings, "model": _energy_model(
        "Solar" if components.get("solar") is True else None,
        "Powerwall" if components.get("battery") is True or count else None)}


def _energy_status(device, data):
    if not isinstance(data, dict):
        raise TeslaError("Tesla Fleet returned unexpected energy status data.")

    def numeric(key, minimum=-10_000_000, maximum=10_000_000):
        return _energy_number(data, key, minimum, maximum)

    battery = numeric("percentage_charged", 0, 100)
    battery_power = numeric("battery_power")
    solar_power = numeric("solar_power")
    grid = (_GRID_STATES.get(_text(data.get("grid_status")).casefold())
            or _GRID_STATES.get(_text(data.get("island_status")).casefold()))
    model = device["model"]
    has_battery = (model in {"Powerwall", "Powerwall + Solar"} or data.get("backup_capable") is True
                   or bool(battery or battery_power or numeric("total_pack_energy", 0)))
    readings = [item for item in (
        reading("batteryPercent", "Powerwall charge", battery, "%") if has_battery else None,
        reading("solarPower", "Solar power", solar_power, "W"),
        reading("homePower", "Home usage", numeric("load_power"), "W"),
        reading("gridPower", "Grid power", numeric("grid_power"), "W"),
        reading("batteryPower", "Powerwall power flow", battery_power, "W") if has_battery else None,
        reading("batteryCapacity", "Reported battery capacity", _kilo(numeric("total_pack_energy", 1)), "kWh")
        if has_battery else None,
        reading("storedEnergy", "Stored energy", _kilo(numeric("energy_left", 0)), "kWh") if has_battery else None,
        reading("gridStatus", "Grid status", grid),
    ) if item]
    if not readings:
        raise TeslaError("Tesla Fleet did not return usable readings for this energy site.")
    timestamp = _text(data.get("timestamp"))
    try:
        recorded = datetime.fromisoformat(timestamp) if len(timestamp) <= 50 else None
        updated = recorded.astimezone(timezone.utc) if recorded and recorded.tzinfo else None
    except (ValueError, OverflowError):
        updated = None
    if updated:
        readings.append(reading("updatedAt", "Updated", updated.isoformat(timespec="seconds")))
    else:
        readings.append(reading("updatedAt", "Last checked", datetime.now(timezone.utc).isoformat(timespec="seconds")))
    return {"readings": readings, "state": grid or "Energy data available", "isReachable": True,
            "model": _energy_model(model, "Solar" if (solar_power or 0) > 0 else None,
                                   "Powerwall" if has_battery else None)}


def _device(product: dict[str, Any]) -> dict[str, Any] | None:
    vin = _text(product.get("vin"))
    site = _site_id(product.get("energy_site_id"))
    if _VIN.fullmatch(vin):
        kind, raw_id, model = "vehicle", vin.upper(), None
        name = _text(product.get("display_name"))
        if not name or vin.casefold() in name.casefold():
            name = "Tesla vehicle"
        state = _VEHICLE_STATES.get(_text(product.get("state")).lower())
        reachable = {"Online": True, "Offline": False}.get(state)
    elif site:
        kind, raw_id = "energy", site
        resource_model = _ENERGY_MODELS.get(_text(product.get("resource_type")).lower())
        components = product.get("components")
        components = components if isinstance(components, dict) else {}
        model = _energy_model(resource_model, "Solar" if components.get("solar") is True else None,
                              "Powerwall" if components.get("battery") is True else None)
        name = _text(product.get("site_name")) or _text(product.get("display_name"))
        if not name or name == raw_id:
            name = f"Tesla {model}" if model else "Tesla energy site"
        state, reachable = "Energy readings not loaded", None
    else:
        return None

    identifier = sha256(raw_id.encode("ascii")).hexdigest()[:24]
    return {
        "id": f"tesla:{kind}:{identifier}",
        "name": name,
        "provider": "tesla",
        "kind": kind,
        "room": None,
        "model": model,
        "address": None,
        "capabilities": {"power": False, "brightness": False, "color": False, "temperature": None},
        "isOn": None,
        "brightness": None,
        "color": None,
        "kelvin": None,
        "isReachable": reachable,
        "state": state,
        "unit": None,
    }


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""
