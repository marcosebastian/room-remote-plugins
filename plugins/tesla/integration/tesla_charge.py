"""Powerwall charge estimates from live energy readings and hourly solar forecasts."""

from bisect import bisect_right
from collections import defaultdict
from datetime import datetime, time, timedelta, timezone
from math import ceil, isfinite
from sqlite3 import Error as DatabaseError
from statistics import median
from threading import Lock

from .device_settings import reading
from .solar import days_near, sun_event


_MAX_SAMPLE_AGE = 300
_HISTORY_SECONDS = 14 * 24 * 3600


def _number(values, key, minimum=0, maximum=10_000_000):
    try:
        value = float(values[key])
    except (KeyError, TypeError, ValueError):
        return None
    return value if isfinite(value) and minimum <= value <= maximum else None


def _sample(device, now, *, require_live=False):
    if device.get("provider") != "tesla" or device.get("kind") != "energy":
        return None
    values = {item["id"]: item["value"] for item in device.get("readings", [])}
    try:
        observed = datetime.fromisoformat(values["updatedAt"])
        age = (now - observed).total_seconds()
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    if age < -30 or (require_live and (age > _MAX_SAMPLE_AGE or device.get("isReachable") is False)):
        return None
    charge = _number(values, "batteryPercent", maximum=100)
    capacity = (_number(values, "batteryCapacity", minimum=0.1, maximum=10_000)
                or _number(values, "estimatedBatteryCapacity", minimum=0.1, maximum=10_000))
    if charge is None or charge >= 100 or capacity is None:
        return None
    return values, observed, capacity * 1000, charge


def _at_current_rate(values, capacity, charge):
    watts = _number(values, "batteryPower", minimum=-10_000_000)
    if watts is None or watts >= 0:
        return None
    minutes = (100 - charge) / 100 * capacity / -watts * 60
    if minutes <= 7 * 24 * 60:
        return reading("powerwallTimeToFullMinutes", "At current rate full charge reached in:",
                       max(1, ceil(minutes)), "min")
    return None


def _has_solar(device, values):
    return (device.get("model") == "Powerwall + Solar" or _number(values, "solarPower", minimum=1) is not None
            or _number(values, "ratedSolarPower", minimum=0.1) is not None)


def _sun_is_set(now, location):
    # Use UTC dates to find the most recent local solar event, even across midnight.
    events = []
    for day in days_near(now.date(), -1, 0):
        for event in ("sunrise", "sunset"):
            instant = sun_event(day, timezone.utc, location["latitude"], location["longitude"], event)
            if instant is not None and instant <= now:
                events.append((instant, event))
    return bool(events) and max(events)[1] == "sunset"


def _solar_finish(values, observed, capacity, charge, zone, points, past_loads):
    epoch = observed.timestamp()
    times = [point[0] for point in points]
    index = bisect_right(times, epoch)
    local_day = observed.astimezone(zone).date()
    midnight = datetime.combine(local_day + timedelta(days=1), time(), zone).timestamp()
    if not 1 <= index < len(points) or times[-1] < midnight:
        return None, "Solar forecast unavailable"

    start_time, _, start_sun = points[index - 1]
    end_time, _, end_sun = points[index]
    sunlight = start_sun + (end_sun - start_sun) * (epoch - start_time) / (end_time - start_time)
    observed_solar = _number(values, "solarPower")
    rated_solar = _number(values, "ratedSolarPower", minimum=0.1, maximum=10_000)
    rated_watts = rated_solar * 1000 if rated_solar else None
    if sunlight >= 120 and observed_solar is not None and observed_solar >= 100:
        watts_per_radiation = observed_solar / sunlight
    elif rated_watts:
        watts_per_radiation = rated_watts / 1000
    else:
        return None, "Needs a daylight reading"

    load = _number(values, "homePower")
    if load is None:
        return None, "Waiting for a home usage reading"

    typical = {hour: median(loads) for hour, loads in past_loads.items() if len(loads) >= 2}
    energy = capacity * charge / 100
    reserve = capacity * (_number(values, "backupReserve", maximum=100) or 0) / 100
    for endpoint, radiation, _ in points[index:]:
        start = max(epoch, endpoint - 3600)
        end = min(endpoint, midnight)
        if end <= start:
            break
        hour = datetime.fromtimestamp(start, zone).hour
        solar = radiation * watts_per_radiation
        if rated_watts:
            solar = min(solar, rated_watts)
        net = solar - typical.get(hour, load)
        change = net * (end - start) / 3600
        if net > 0 and energy + change >= capacity:
            completion = start + (capacity - energy) / net * 3600
            rounded = min(midnight, ceil(completion / 300) * 300)
            return datetime.fromtimestamp(rounded, zone), None
        energy = max(min(energy, reserve), energy + change)
    return None, "Unlikely to reach full today"


class TeslaChargeEstimates:
    def __init__(self, store, weather):
        self.store = store
        self.weather = weather
        self._forecasts = {}
        self._lock = Lock()
        with store.connection() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS tesla_home_load (
                    device_id TEXT NOT NULL,
                    interval_start INTEGER NOT NULL,
                    observed_at INTEGER NOT NULL,
                    watts REAL NOT NULL,
                    PRIMARY KEY (device_id, interval_start)
                )
            """)

    def observe(self, device):
        """Called after an existing energy refresh. Inventory reads never contact the forecast service."""
        sample = _sample(device, datetime.now(timezone.utc), require_live=True)
        if sample is None:
            return
        values, observed, capacity, charge = sample
        if not _has_solar(device, values):
            return
        identifier = device["id"]
        with self._lock:
            previous = self._forecasts.get(identifier)
            if previous and previous[0] >= observed:
                return
        try:
            loads = self._record_load(identifier, observed, _number(values, "homePower"))
            location = self.weather.location()
        except DatabaseError:
            return
        if location is None:
            result = [reading("powerwallChargeForecastStatus", "Solar outlook", "Set your Weather city for a solar estimate")]
        else:
            result = self._forecast(values, observed, capacity, charge, loads, location)
        with self._lock:
            previous = self._forecasts.get(identifier)
            if previous is None or previous[0] <= observed:
                self._forecasts[identifier] = (observed, result)

    def _record_load(self, identifier, observed, watts):
        timestamp = int(observed.timestamp())
        with self.store.connection(write=watts is not None) as db:
            if watts is not None:
                db.execute("DELETE FROM tesla_home_load WHERE interval_start < ?", (timestamp - _HISTORY_SECONDS,))
                db.execute("""
                    INSERT INTO tesla_home_load (device_id, interval_start, observed_at, watts) VALUES (?, ?, ?, ?)
                    ON CONFLICT(device_id, interval_start) DO UPDATE
                    SET observed_at = excluded.observed_at, watts = excluded.watts
                    WHERE excluded.observed_at > tesla_home_load.observed_at
                """, (identifier, timestamp // 1800 * 1800, timestamp, watts))
            return db.execute("""
                SELECT observed_at, watts FROM tesla_home_load
                WHERE device_id = ? AND interval_start >= ? AND observed_at < ?
            """, (identifier, timestamp - _HISTORY_SECONDS, timestamp)).fetchall()

    def _forecast(self, values, observed, capacity, charge, loads, location):
        forecast = self.weather.solar_forecast(location)
        if forecast is None:
            return [reading("powerwallChargeForecastStatus", "Solar outlook", "Solar forecast unavailable")]
        zone, points = forecast
        hours = defaultdict(list)
        for load in loads:
            hours[datetime.fromtimestamp(load["observed_at"], zone).hour].append(load["watts"])
        finish, status = _solar_finish(values, observed, capacity, charge, zone, points, hours)
        if finish is None:
            return [reading("powerwallChargeForecastStatus", "Solar outlook", status)]
        return [reading("powerwallEstimatedFullAt", "Estimated full", finish.isoformat(timespec="seconds")),
                reading("powerwallChargeForecastZone", "Forecast time zone", zone.key)]

    def readings(self, device):
        now = datetime.now(timezone.utc)
        sample = _sample(device, now)
        if sample is None:
            return []
        values, observed, capacity, charge = sample
        current = _at_current_rate(values, capacity, charge)
        with self._lock:
            forecast = self._forecasts.get(device["id"])
            predicted = forecast[1] if forecast and observed == forecast[0] else []
        if _has_solar(device, values):
            try:
                location = self.weather.location()
            except DatabaseError:
                location = None
            if location and _sun_is_set(now, location):
                predicted = [reading("powerwallChargeForecastStatus", "Solar outlook", "Sun is set")]
        return ([current] if current else []) + predicted
