"""Data update coordinator for the Zeekr charger integration.

Static data (basic/employ/protection/WiFi/BLE info) is fetched once per
connection and cached. Telemetry and power status refresh every cycle; charge
mode and home/grid current config are slow-changing and refresh every Nth.

A transient BLE disconnect does not raise UpdateFailed — we return last-known
data and let the client's own reconnection logic recover, so entities don't
flicker unavailable on every proxy hiccup. That patience is bounded by
STALE_DATA_GRACE_SECONDS: past it the coordinator does fail, because a charger
that is off or wedged must not keep presenting a frozen set of plausible
readings as though everything were fine.
"""

from __future__ import annotations

import logging
import time
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .ble_client import ZeekrBleClient
from .const import (
    AUTH_FAILURES_BEFORE_REAUTH,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    POLL_BUDGET_SECONDS,
    SLOW_QUERY_EVERY_N_CYCLES,
    STALE_DATA_GRACE_SECONDS,
    STATIC_REFETCH_MIN_INTERVAL,
)
from .protocol import charge_mode_name

_LOGGER = logging.getLogger(__name__)


def _is_real_config(value: Any) -> bool:
    """True when a config query returned parsed fields, not just a hex dump.

    parse_config_json falls back to {"raw_hex": ...} when it cannot find JSON
    in the response. That is truthy but carries nothing usable, so it must not
    count as "static data fetched".
    """
    return bool(value) and set(value) != {"raw_hex"}


_EMPTY_DATA: dict[str, Any] = {
    "connected": False,
    "heartbeat_state": {},
    "heartbeat_stats": {"total_heartbeats": 0, "seconds_since_last_heartbeat": None},
    "connection_status": {},
    "telemetry": {},
    "current_config": {},
    "power_status": {},
    "basic_info": {},
    "employ_info": {},
    "protection_info": {},
    "wifi_config": {},
    "wifi_status": {},
    "ble_info": {},
    "charge_mode": None,
    "charge_mode_name": None,
}


class ZeekrChargerCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Coordinates polling for one Zeekr charger."""

    def __init__(
        self,
        hass: HomeAssistant,
        client: ZeekrBleClient,
        config_entry: ConfigEntry | None = None,
        update_interval: timedelta = timedelta(seconds=DEFAULT_SCAN_INTERVAL),
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            config_entry=config_entry,
            update_interval=update_interval,
        )
        self.client = client
        self.solar_controller: Any = None
        self._static_data_fetched = False
        self._last_connection_state = False
        self._last_static_attempt: float = 0.0
        self._cycle = 0
        # Wall-clock time of the last poll that actually reached the charger.
        # Drives the stale-data grace window (see _async_update_data).
        self._last_good_poll: float = time.monotonic()

    async def force_refresh_static_data(self) -> None:
        """Re-fetch all once-per-connection data on the next refresh."""
        self._static_data_fetched = False
        self._last_static_attempt = 0.0
        await self.async_request_refresh()

    async def _async_update_data(self) -> dict[str, Any]:
        if not self.client.is_connected:
            # Reconnection is the client's job; keep serving last-known data
            # for a while so entities don't flicker on every proxy hiccup.
            return self._serve_last_known("charger not connected")

        try:
            data = await self._poll()
        except Exception as exc:  # noqa: BLE001
            # Transient BLE errors mid-poll: same policy as disconnects.
            return self._serve_last_known(f"poll cycle failed: {exc}")

        self._last_good_poll = time.monotonic()
        return data

    def _serve_last_known(self, reason: str) -> dict[str, Any]:
        """Return cached data during a BLE outage, until patience runs out.

        The grace window exists because this charger drops its link routinely
        and recovers on its own; failing on the first missed cycle would make
        every entity flicker. But the window has to end. Serving stale data
        forever meant a charger that was powered off, out of range, or with a
        wedged BLE stack looked perfectly healthy — every sensor holding a
        plausible last value with nothing anywhere saying otherwise.
        """
        if self.client.consecutive_auth_failures >= AUTH_FAILURES_BEFORE_REAUTH:
            # Not a connectivity problem — the charger is refusing to
            # authenticate. Surface it as a repair the user can act on.
            raise ConfigEntryAuthFailed(
                "Charger is not responding to authentication; power cycle it "
                "to recover its BLE stack"
            )

        stale_for = time.monotonic() - self._last_good_poll
        if stale_for > STALE_DATA_GRACE_SECONDS:
            raise UpdateFailed(
                f"No successful poll for {stale_for:.0f}s ({reason})"
            )

        _LOGGER.debug("Serving last-known data (%.0fs stale): %s", stale_for, reason)
        return self.data or dict(_EMPTY_DATA)

    @property
    def seconds_since_good_poll(self) -> float:
        """How long since a poll actually reached the charger."""
        return time.monotonic() - self._last_good_poll

    async def _poll(self) -> dict[str, Any]:
        prev = self.data or {}
        self._cycle += 1
        deadline = time.monotonic() + POLL_BUDGET_SECONDS

        def budget_left() -> bool:
            return time.monotonic() < deadline

        # Refetch static data after every (re)connection.
        connected = self.client.is_connected
        if connected and not self._last_connection_state:
            self._static_data_fetched = False
            self._last_static_attempt = 0.0
        self._last_connection_state = connected

        static_keys = (
            "basic_info",
            "employ_info",
            "protection_info",
            "wifi_config",
            "wifi_status",
            "ble_info",
        )
        static = {key: prev.get(key, {}) for key in static_keys}
        # Seven config queries at a full response timeout each is far more than
        # one cycle's budget, so a charger that isn't answering them must not be
        # re-asked every cycle — that alone used to starve the poll loop.
        if not self._static_data_fetched and (
            time.monotonic() - self._last_static_attempt >= STATIC_REFETCH_MIN_INTERVAL
        ):
            self._last_static_attempt = time.monotonic()
            fetched = await self._fetch_static_data(deadline)
            # Never let a failed refetch wipe data we already have. The
            # charger answers these queries reliably only on the first
            # session after a reconnect, so an empty result means "ask again
            # later", not "this charger has no model number".
            static = {key: (fetched.get(key) or prev.get(key) or {}) for key in static_keys}
            # Only stop refetching once the charger told us something real.
            # parse_config_json returns {"raw_hex": ...} when it can't find any
            # JSON — truthy, but it contains no model number, so treating it as
            # success left device_info permanently stuck on its fallbacks.
            self._static_data_fetched = _is_real_config(static.get("basic_info"))

        # Telemetry first, every cycle: it carries charger state, car-connected
        # and the live session figures, and the charger almost never volunteers
        # a heartbeat on its own.
        await self.client.request_telemetry()

        # Power status carries the live charge rate, so it is also every cycle.
        power_status = (
            await self.client.query_power_status() if budget_left() else None
        )

        # Charge mode and home/grid current config only change when somebody
        # changes them. Reading them every cycle was most of the reason a cycle
        # took ~32s against a 15s interval; every Nth cycle is ample.
        slow_due = self._cycle % SLOW_QUERY_EVERY_N_CYCLES == 1
        current_config = None
        charge_mode = None
        if slow_due and budget_left():
            current_config = await self.client.query_home_current_config()
        if slow_due and budget_left():
            charge_mode = await self.client.query_charge_mode()
        if not budget_left():
            _LOGGER.debug("Poll budget (%.0fs) exhausted; deferring remaining queries",
                          POLL_BUDGET_SECONDS)

        heartbeat_state = self.client.get_heartbeat_state()
        heartbeat_stats = self.client.get_heartbeat_stats()
        connection_status = self.client.get_connection_status()
        telemetry = self.client.get_last_telemetry()

        telemetry_dict: dict[str, Any] = {}
        if telemetry:
            session_energy = telemetry.session_energy_kwh
            offset = self.client.get_session_energy_offset()
            if offset is not None:
                session_energy = max(0.0, session_energy - offset)
            telemetry_dict = {
                **telemetry.__dict__,
                "voltage_v": round(telemetry.voltage_v, 1),
                "current_a": round(telemetry.current_a, 1),
                "session_energy_kwh": round(session_energy, 4),
                "session_energy_kwh_raw": round(telemetry.session_energy_kwh, 4),
                "session_runtime_seconds": telemetry.runtime_seconds,
            }
            if not self.client.telemetry_is_live:
                # Session has ended: the charger only reports these while
                # charging, so holding the final reading makes a stopped
                # charger look like it is still drawing current. Session
                # totals are kept — they are the completed session's result.
                telemetry_dict["voltage_v"] = None
                telemetry_dict["current_a"] = None
                telemetry_dict["temperature_c"] = None
            # Prefer the session tracker's runtime if the frame's counter is 0.
            if (
                telemetry.runtime_seconds == 0
                and heartbeat_stats.get("charging_session_active")
                and heartbeat_stats.get("charging_session_duration")
            ):
                telemetry_dict["session_runtime_seconds"] = int(
                    heartbeat_stats["charging_session_duration"]
                )

        hb_dict = dict(heartbeat_state.__dict__)
        hb_dict.pop("telemetry", None)  # dataclass instance, not JSON-friendly

        return {
            **static,
            "current_config": current_config.__dict__ if current_config else prev.get("current_config", {}),
            "power_status": power_status.__dict__ if power_status else prev.get("power_status", {}),
            "charge_mode": charge_mode if charge_mode is not None else prev.get("charge_mode"),
            "charge_mode_name": charge_mode_name(
                charge_mode if charge_mode is not None else prev.get("charge_mode")
            ),
            "heartbeat_state": hb_dict,
            "heartbeat_stats": heartbeat_stats,
            "connection_status": connection_status,
            "telemetry": telemetry_dict,
            "connected": self.client.is_connected,
        }

    async def _fetch_static_data(self, deadline: float | None = None) -> dict[str, Any]:
        """Fetch all once-per-connection data, tolerating individual failures."""
        static: dict[str, Any] = {}
        for key, query in (
            ("basic_info", self.client.query_basic_info),
            ("employ_info", self.client.query_employ_info),
            ("protection_info", self.client.query_protection_info),
            ("wifi_config", self.client.query_wifi_config),
            ("ble_info", self.client.query_ble_info),
            ("wifi_status", self.client.query_wifi_status),
        ):
            if deadline is not None and time.monotonic() >= deadline:
                _LOGGER.debug("Static fetch out of budget before %s", key)
                break
            try:
                static[key] = await query() or {}
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning("Static fetch of %s failed: %s", key, exc)
                static[key] = {}

        # Network status merges into wifi_status (error codes surface there).
        if deadline is not None and time.monotonic() >= deadline:
            return static
        try:
            network_status = await self.client.query_network_status()
            if network_status:
                static["wifi_status"].update(network_status)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("Network status fetch failed: %s", exc)

        return static

    async def async_shutdown(self) -> None:
        await super().async_shutdown()
        if self.client:
            await self.client.async_disconnect()

    async def force_reconnect(self) -> bool:
        """User-triggered reconnect; refetches static data on success."""
        success = await self.client.force_reconnect()
        if success:
            self._static_data_fetched = False
            self._last_static_attempt = 0.0
            self._last_good_poll = time.monotonic()
            await self.async_request_refresh()
        return success
