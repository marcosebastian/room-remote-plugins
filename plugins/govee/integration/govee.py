"""Govee device and personal scene access through the LAN and Cloud APIs."""

from __future__ import annotations

import base64
import errno
import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, TypeVar
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import govee_lan
from .govee_lan import GoveeError, light_id
from .plugin_alerts import PluginAuthorizationRejected


_COMMAND_CAPABILITIES = {
    "power": ("powerSwitch", "devices.capabilities.on_off"),
    "brightness": ("brightness", "devices.capabilities.range"),
    "color": ("colorRgb", "devices.capabilities.color_setting"),
    "temperature": ("colorTemperatureK", "devices.capabilities.color_setting"),
}
_SCENE_KINDS = {"diyScene": "diy", "snapshot": "snapshot"}
_API = "https://openapi.api.govee.com/router/api/v1"
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_CH = ("red", "green", "blue")
_CLOUD_SETUP = "Connect Govee Cloud with a Govee API key in Room Remote Client Settings."
_Result = TypeVar("_Result")


class GoveeCloudError(GoveeError):
    def __init__(self, status: int) -> None:
        self.status = status
        if status in {401, 403}:
            message = "Govee Cloud rejected the API key. Check the key configured on Room Remote."
        elif status == 429:
            message = "Govee Cloud is rate limiting requests. Try again in a moment."
        else:
            message = f"Govee Cloud returned error {status}."
        super().__init__(message)


class _AuthorizationRejected(GoveeCloudError, PluginAuthorizationRejected):
    pass


class GoveeProvider:
    def __init__(self, api_key: str | None = None, *, mode: str = "auto") -> None:
        if mode not in ("auto", "cloud", "lan"):
            raise ValueError("Govee connection mode must be auto, cloud or lan.")
        key = api_key.strip() if api_key else ""
        self._mode = mode
        self._cloud = _Cloud(key) if key else None
        self._cloud_devices: dict[str, dict[str, Any]] = {}
        self._scene_targets: dict[str, dict[str, Any]] = {}
        self.discovery_warning: str | None = None
        self.scene_warning: str | None = None

    @property
    def connection_mode(self) -> str:
        return self._mode

    def validate_cloud(self) -> int:
        if self._cloud is None:
            raise GoveeError(_CLOUD_SETUP)
        return len(self._cloud.devices())

    def discover(self) -> list[dict[str, Any]]:
        self.discovery_warning = None
        if self._mode == "cloud" and self._cloud is None:
            self.discovery_warning = _CLOUD_SETUP
            raise GoveeError(_CLOUD_SETUP)

        warnings = []
        local_error = None
        cloud_error = None
        lights = {}
        cloud = self._cloud if self._mode != "lan" else None
        with ThreadPoolExecutor(max_workers=2) as pool:
            local_job = pool.submit(govee_lan.discover) if self._mode != "cloud" else None
            cloud_job = pool.submit(cloud.devices) if cloud else None
            if local_job is not None:
                try:
                    lights = {light["id"]: light for light in local_job.result()}
                except GoveeError as error:
                    local_error = error

            if cloud_job is not None:
                try:
                    self._cloud_devices = cloud_job.result()
                except GoveeError as error:
                    cloud_error = error
                    warnings.append(str(error))

        cloud_available = cloud is not None and cloud_error is None and bool(self._cloud_devices)
        if cloud is not None and cloud_available:
            base_lights = lights.copy()

            def fetch(device: dict[str, Any]) -> tuple[dict[str, Any], bool]:
                identity = light_id(device["device"])
                local = base_lights.get(identity)
                if local is not None and local["isReachable"] is True:
                    return _merge(device, local), True
                try:
                    state = cloud.capabilities("device/state", device)
                except GoveeError:
                    return _merge(device, local), False
                return _merge(device, local, state), True

            failures = 0
            for light, refreshed in _collect(self._cloud_devices, fetch):
                lights[light["id"]] = light
                failures += not refreshed
            if failures:
                noun = "light" if failures == 1 else "lights"
                warnings.append(f"Govee Cloud couldn’t refresh {failures} {noun}.")

        local_warning = None
        if local_error is not None:
            cause = local_error.__cause__
            port_busy = isinstance(cause, OSError) and cause.errno == errno.EADDRINUSE
            if not port_busy or not cloud_available:
                local_warning = str(local_error)
                if port_busy and self._cloud is None:
                    local_warning = f"{local_warning} {_CLOUD_SETUP}"
                warnings.insert(0, local_warning)

        self.discovery_warning = " ".join(warnings) if warnings else None
        if not lights and cloud_error is not None:
            raise cloud_error
        if not lights and cloud is None and local_error is not None:
            if local_warning and local_warning != str(local_error):
                raise GoveeError(local_warning) from local_error
            raise local_error
        return sorted(lights.values(), key=lambda light: light["id"])

    def send(self, light: dict[str, Any], command: dict[str, Any]) -> None:
        if self._mode == "cloud" and self._cloud is None:
            raise GoveeError(_CLOUD_SETUP)
        change = _normalized(light, command)
        cloud = self._cloud if self._mode != "lan" else None
        device = self._cloud_devices.get(light["id"])
        if light.get("address") and self._mode != "cloud":
            try:
                if change["type"] == "temperature" and not 2000 <= change["value"] <= 9000:
                    raise GoveeError("That color temperature requires Govee Cloud.")
                govee_lan.send(light, change)
                return
            except GoveeError:
                if cloud is None or device is None:
                    raise
        if cloud is None or device is None:
            raise GoveeError("This Govee light has no available connection. Refresh the lights and try again.")

        name, value = change["type"], change["value"]
        capability = _capability(device["capabilities"], name)
        if capability is None:
            raise GoveeError("This Govee light doesn’t support that control.")
        if name == "power":
            value = int(value)
        elif name == "brightness":
            value = _clamp(value, _range(capability) or (1, 100))
        elif name == "color":
            value = (value["red"] << 16) | (value["green"] << 8) | value["blue"]
        elif name == "temperature":
            value = _clamp(value, _range(capability) or (2000, 9000))

        cloud.control(_target(device, capability, value))

    def scenes(self) -> list[dict[str, Any]]:
        self.scene_warning = None
        if self._cloud is None:
            self.scene_warning = "Configure a Govee API key on Room Remote to import and run Govee DIY scenes and snapshots."
            return []

        self._cloud_devices = self._cloud.devices()
        entries: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
        failures: list[str] = []
        for scenes, problem in _collect(self._cloud_devices, self._read_scenes):
            for scene, target in scenes:
                entries.setdefault(scene["id"], (scene, target))
            if problem:
                failures.append(problem)
        self._scene_targets = {identity: target for identity, (_, target) in entries.items()}
        if failures:
            noun = "light" if len(failures) == 1 else "lights"
            self.scene_warning = f"Govee couldn’t refresh DIY scenes for {len(failures)} {noun}. {min(failures)}"
        return sorted((scene for scene, _ in entries.values()), key=lambda item: (item["name"].casefold(), item["id"]))

    def activate(self, scene_id: str) -> None:
        if self._cloud is None:
            raise GoveeError("Configure a Govee API key on Room Remote to run saved Govee scenes.")
        target = self._scene_targets.get(scene_id)
        if target is None:
            raise GoveeError("This Govee scene is unavailable. Refresh the scenes and try again.")
        self._cloud.control(target)

    def _read_scenes(self, device: dict[str, Any]) -> tuple[list[tuple[dict[str, Any], dict[str, Any]]], str | None]:
        caps = device["capabilities"]
        listed = _scene_entries(device, caps)
        try:
            custom = self._cloud.capabilities("device/diy-scenes", device)
        except GoveeError as error:
            advertises_diy = any(capability.get("instance") in {"lightScene", "diyScene"} for capability in caps)
            if isinstance(error, GoveeCloudError) and error.status in {400, 404, 422} and not advertises_diy:
                return listed, None
            return listed, str(error)
        # Listed capabilities carry the model’s activation type when both endpoints return the same scene.
        return listed + _scene_entries(device, custom), None


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        return None


class _Cloud:
    def __init__(self, key: str) -> None:
        self._key = key

    def devices(self) -> dict[str, dict[str, Any]]:
        envelope = self._query("user/devices")
        records = envelope.get("data", envelope.get("payload"))
        if not isinstance(records, list):
            raise GoveeError("Govee Cloud returned an unexpected device list.")

        devices = {}
        for device in records:
            if not isinstance(device, dict) or not _text(device.get("device")) or not _text(device.get("sku")):
                continue
            capabilities = _objects(device.get("capabilities"))
            target_type = device.get("type")
            if target_type:
                supported = target_type == "devices.types.light"
            else:
                supported = _capability(capabilities, "power") is not None and any(
                    _capability(capabilities, option) is not None for option in ("brightness", "color", "temperature")
                )
            if supported:
                devices.setdefault(light_id(device["device"]), {**device, "capabilities": capabilities})
        return devices

    def capabilities(self, path: str, device: dict[str, Any]) -> list[dict[str, Any]]:
        envelope = self._query(path, {"sku": device["sku"], "device": device["device"]})
        response = envelope.get("payload", envelope.get("data"))
        if not isinstance(response, dict) or not isinstance(response.get("capabilities"), list):
            raise GoveeError("Govee Cloud returned an unexpected capability list.")
        returned_device = response.get("device")
        if isinstance(returned_device, str) and light_id(returned_device) != light_id(device["device"]):
            raise GoveeError("Govee Cloud returned data for a different device.")
        return _objects(response["capabilities"])

    def control(self, payload: dict[str, Any]) -> None:
        self._query("device/control", payload)

    def _query(self, path: str, target: dict[str, Any] | None = None) -> dict[str, Any]:
        body = None
        if target is not None:
            body = json.dumps({"requestId": str(uuid.uuid4()), "payload": target}, separators=(",", ":")).encode()
        request = Request(
            f"{_API}/{path}",
            data=body,
            headers={"Govee-API-Key": self._key, "Accept": "application/json", "Content-Type": "application/json"},
        )
        try:
            with build_opener(_NoRedirects()).open(request, timeout=8) as response:
                payload = response.read(_MAX_RESPONSE_BYTES + 1)
        except HTTPError as error:
            error.close()
            failure = _AuthorizationRejected if error.code == 401 else GoveeCloudError
            raise failure(error.code) from error
        except (URLError, OSError):
            raise GoveeError("Couldn’t reach Govee Cloud. Check Room Remote’s internet connection and try again.") from None

        if len(payload) > _MAX_RESPONSE_BYTES:
            raise GoveeError("Govee Cloud returned an unusually large response.")
        try:
            envelope = json.loads(payload)
        except (ValueError, RecursionError):
            raise GoveeError("Govee Cloud returned an unexpected response.") from None
        status = _integer(envelope.get("code")) if isinstance(envelope, dict) else None
        if status is None:
            raise GoveeError("Govee Cloud returned an unexpected response.")
        if not 200 <= status <= 299:
            failure = _AuthorizationRejected if status == 401 else GoveeCloudError
            raise failure(status)
        return envelope


def _collect(
    devices: dict[str, dict[str, Any]], operation: Callable[[dict[str, Any]], _Result],
) -> list[_Result]:
    if not devices:
        return []
    with ThreadPoolExecutor(max_workers=min(8, len(devices))) as pool:
        return list(pool.map(operation, devices.values()))


def _merge(
    device: dict[str, Any], local: dict[str, Any] | None, state: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    statuses = state or []
    power = _boolean(_state(statuses, "power"))
    brightness = _integer(_state(statuses, "brightness"))
    rgb = _integer(_state(statuses, "color"))
    kelvin = _integer(_state(statuses, "temperature"))
    online = _boolean(_state(statuses, "online"))
    has_local_state = local is not None and local["isReachable"] is True
    capabilities = device["capabilities"]
    temperature = _capability(capabilities, "temperature")

    cloud_color = None
    if rgb is not None and 0 <= rgb <= 0xFFFFFF:
        cloud_color = {"red": (rgb >> 16) & 255, "green": (rgb >> 8) & 255, "blue": rgb & 255}

    selected_kelvin = local["kelvin"] if has_local_state else (kelvin if kelvin and kelvin > 0 else None)
    selected_color = local["color"] if has_local_state else cloud_color
    reachable = True if has_local_state or online is True else (None if local is not None else online)

    return {
        "id": light_id(device["device"]),
        "name": _text(device.get("deviceName")) or (local["name"] if local else f"Govee {device['sku']}"),
        "brand": "govee",
        "room": None,
        "model": device["sku"],
        "address": local["address"] if local else None,
        "capabilities": {
            "power": _capability(capabilities, "power") is not None,
            "brightness": _capability(capabilities, "brightness") is not None,
            "color": _capability(capabilities, "color") is not None,
            "temperature": list(_range(temperature) or (2000, 9000)) if temperature else None,
        },
        "isOn": local["isOn"] if has_local_state else power,
        "brightness": local["brightness"] if has_local_state else (brightness if brightness and 1 <= brightness <= 100 else None),
        "color": selected_color if selected_kelvin is None else None,
        "kelvin": selected_kelvin,
        "isReachable": reachable,
    }


def _state(state: list[dict[str, Any]], name: str) -> Any:
    if name == "online":
        capability = next((item for item in state if item.get("instance") == "online"), {})
    else:
        capability = _capability(state, name) or {}
    value = capability.get("state")
    return value.get("value") if isinstance(value, dict) else None


def _capability(caps: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    instance, kind = _COMMAND_CAPABILITIES[name]
    return next((cap for cap in caps if cap.get("instance") == instance and cap.get("type") == kind), None)


def _range(capability: dict[str, Any]) -> tuple[int, int] | None:
    limits = _mapping(_mapping(capability.get("parameters")).get("range"))
    lower, upper = _integer(limits.get("min")), _integer(limits.get("max"))
    return (lower, upper) if lower is not None and upper is not None and lower <= upper else None


def _normalized(light: dict[str, Any], command: dict[str, Any]) -> dict[str, Any]:
    kind, value = command.get("type"), command.get("value")
    supported = _mapping(light.get("capabilities"))
    if light.get("brand") != "govee" or not isinstance(kind, str) or kind not in _COMMAND_CAPABILITIES or not supported.get(kind):
        raise GoveeError("This Govee light doesn’t support that control.")

    if kind == "power" and type(value) is bool:
        return {"type": kind, "value": value}
    if kind == "color" and isinstance(value, dict) and all(type(value.get(channel)) is int for channel in _CH):
        return {"type": kind, "value": {channel: _clamp(value[channel], (0, 255)) for channel in _CH}}
    if kind == "brightness" and type(value) is int:
        return {"type": kind, "value": _clamp(value, (1, 100))}
    if kind == "temperature" and type(value) is int:
        return {"type": kind, "value": _clamp(value, supported[kind])}
    raise GoveeError("The Govee command value is invalid.")


def _target(device: dict[str, Any], cap: dict[str, Any], value: Any) -> dict[str, Any]:
    return {
        "sku": device["sku"],
        "device": device["device"],
        "capability": {"type": cap["type"], "instance": cap["instance"], "value": value},
    }


def _scene_entries(
    device: dict[str, Any], capabilities: list[dict[str, Any]],
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    identity = light_id(device["device"])
    name = _text(device.get("deviceName")) or f"Govee {device['sku']}"
    scenes = []
    for capability in capabilities:
        kind = _SCENE_KINDS.get(_text(capability.get("instance")))
        if kind is None or not isinstance(capability.get("type"), str):
            continue
        for option in _objects(_mapping(capability.get("parameters")).get("options")):
            scene_name, value = _text(option.get("name")), option.get("value")
            if not scene_name or value is None:
                continue
            try:
                canonical = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
                suffix = base64.b64encode(canonical.replace("/", "\\/").encode()).decode()
            except (ValueError, RecursionError):
                continue
            scene = {
                "id": f"govee:scene:{identity.removeprefix('govee:')}:{kind}:{suffix}",
                "name": scene_name,
                "brand": "govee",
                "kind": kind,
                "deviceID": identity,
                "deviceName": name,
                "lightCount": 1,
            }
            scenes.append((scene, _target(device, capability, value)))
    return scenes


def _mapping(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _objects(value: Any) -> list[dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _clamp(value: int, limits: tuple[int, int] | list[int]) -> int:
    return min(max(value, limits[0]), limits[1])


def _integer(value: Any) -> int | None:
    if type(value) is int:
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            pass
    return None


def _boolean(value: Any) -> bool | None:
    if type(value) is bool:
        return value
    if isinstance(value, str):
        if value.casefold() in {"true", "on"}:
            return True
        if value.casefold() in {"false", "off"}:
            return False
    number = _integer(value)
    return bool(number) if number in {0, 1} else None
