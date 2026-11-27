"""Diagnostics for the Zeekr charger integration.

The client already tracks everything worth knowing when something goes wrong —
per-opcode RX counts, which opcodes are resting or retired, reconnect history —
so surface it as a downloadable dump instead of asking users to read attributes
off a sensor.
"""

from __future__ import annotations

from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant

from . import ZeekrConfigEntry

# The BLE MAC identifies the user's hardware, and the WiFi SSID names their
# home network. Neither is needed to debug a protocol problem.
TO_REDACT = {
    "device_address",
    "discovered_address",
    "ssid",
    "ssid_or_value",
    "password",
    "password_set",
    "wifi_mac_address",
}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: ZeekrConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    runtime = entry.runtime_data
    coordinator = runtime.coordinator
    solar = runtime.solar_controller

    return async_redact_data(
        {
            "entry": {
                "options": dict(entry.options),
                "version": entry.version,
            },
            "coordinator": {
                "last_update_success": coordinator.last_update_success,
                "seconds_since_good_poll": round(
                    coordinator.seconds_since_good_poll, 1
                ),
                "update_interval_s": (
                    coordinator.update_interval.total_seconds()
                    if coordinator.update_interval
                    else None
                ),
            },
            "solar": {
                "enabled": solar.settings.enabled,
                "grid_excludes_charger": solar.settings.grid_excludes_charger,
                "phases": solar.settings.phases,
                "grid_power_inverted": solar.settings.grid_power_inverted,
                "min_current_a": solar.settings.min_current_a,
                "max_current_a": solar.settings.max_current_a,
                "battery_priority_soc": solar.settings.battery_priority_soc,
                "status": vars(solar.status),
            },
            "data": coordinator.data,
        },
        TO_REDACT,
    )
