"""Constants for the Zeekr Charger integration."""

from __future__ import annotations

DOMAIN = "zeekr_charger"

CONFIG_FLOW_VERSION = 1

# Config entry data
CONF_SERIAL = "serial"
CONF_DEVICE_ADDRESS = "device_address"

# Options
CONF_SOLAR_GRID_POWER_ENTITY = "solar_grid_power_entity"
CONF_SOLAR_BATTERY_SOC_ENTITY = "solar_battery_soc_entity"
CONF_GRID_POWER_INVERTED = "grid_power_inverted"
CONF_SOLAR_GRID_EXCLUDES_CHARGER = "solar_grid_excludes_charger"
CONF_RESPONSE_TIMEOUT = "response_timeout"
CONF_RECONNECT_MAX_ATTEMPTS = "reconnect_max_attempts"
CONF_RECONNECT_INITIAL_DELAY = "reconnect_initial_delay"
CONF_RECONNECT_MAX_DELAY = "reconnect_max_delay"
CONF_HEARTBEAT_STALE_THRESHOLD = "heartbeat_stale_threshold"

# Polling
# Measured on real hardware (2026-08-22): 64 completed cycles in 2071s of
# connected uptime — ~32s apart — against the 15s this used to be set to, so
# every poll overran its own interval. Four sequential nudged round-trips
# simply cost that much.
#
# With SLOW_QUERY_EVERY_N_CYCLES below, a steady-state poll is one request and
# measures 2.2s on the same hardware (5.5s on a slow-query cycle), so 15s fits
# with room to spare and gives usable resolution during a charging session.
# A degraded cycle — one where the charger drops a reply and a request runs to
# its full timeout — can still overrun 15s. That is fine: the coordinator
# schedules the next refresh from the end of the last one, so a slow cycle
# simply runs late and the next one recovers. What it no longer does is
# overrun on *every* cycle, which is what the 15s/32s mismatch used to mean.
DEFAULT_SCAN_INTERVAL = 15  # seconds between coordinator refresh cycles
HEARTBEAT_SEND_INTERVAL = 20  # seconds between client-sent 0xB5 keep-alives

# Gate on starting *new* requests within a poll cycle: once this much wall
# clock has gone, the remaining queries are skipped and keep their previous
# values. It is not a hard ceiling on poll duration — a request already in
# flight runs to its own timeout — so worst case is roughly this plus one
# DEFAULT_RESPONSE_TIMEOUT. Keep it below DEFAULT_SCAN_INTERVAL so a healthy
# cycle never defers work it had time for.
POLL_BUDGET_SECONDS = 12.0

# Charge mode and home/grid current config change only when someone changes
# them, so they don't need re-reading every cycle. Telemetry and power status
# (the live charge rate) are fetched every cycle.
SLOW_QUERY_EVERY_N_CYCLES = 4

# Minimum gap between attempts to refetch static (once-per-connection) data
# when the charger hasn't answered yet. Without this the coordinator retried
# all seven config queries every cycle, which is what starved the poll loop.
STATIC_REFETCH_MIN_INTERVAL = 60.0

# BLE request/response timeout. This was raised to 30s when replies appeared
# to take that long, but that was the notify-flush behaviour, not latency:
# every measured reply arrives 0.089-0.315s after a write. With nudging every
# 2s a reply lands within ~2.5s of the request, so 12s allows several nudge
# attempts while failing fast instead of stalling the whole poll cycle.
# User-tunable.
DEFAULT_RESPONSE_TIMEOUT = 12.0
AUTH_RESPONSE_TIMEOUT = 20.0

# Telemetry (0xB5) is only answered while a charging session is active. When
# idle it never replies, so a long timeout just stalls every poll cycle for
# nothing. Replies land ~0.2s after a nudge, so a few nudge attempts is ample.
TELEMETRY_RESPONSE_TIMEOUT = 6.0

# A response that misses its window is still good data — cache it this long so
# the next request for that opcode can use it instead of re-paying the wait.
LATE_RESPONSE_MAX_AGE = 180.0

# This charger does not deliver a queued notification until another write
# arrives — measured on real hardware, a 0xB0 reply sat undelivered for 31s
# and landed 0.2s after the next heartbeat went out. So while waiting for a
# response we poke it at this interval to flush the reply out.
RESPONSE_NUDGE_INTERVAL = 2.0

# Reconnection defaults (user-tunable via options)
DEFAULT_RECONNECT_MAX_ATTEMPTS = 10
DEFAULT_RECONNECT_INITIAL_DELAY = 5.0
DEFAULT_RECONNECT_MAX_DELAY = 300.0

# The GATT link can stay nominally "connected" while the charger goes silent.
# If nothing (heartbeat or any notification) arrives within this window we
# force a full disconnect+reconnect cycle. Heartbeats are sent every
# HEARTBEAT_SEND_INTERVAL, so 90s tolerates a few missed cycles.
DEFAULT_HEARTBEAT_STALE_THRESHOLD = 120.0

# How long the coordinator keeps serving last-known data through a BLE outage
# before it gives up and reports failure. Transient proxy hiccups recover well
# inside this; a charger that is off, out of range or with a wedged BLE stack
# does not, and pretending otherwise leaves every sensor frozen at a plausible
# but stale value with no indication anything is wrong.
STALE_DATA_GRACE_SECONDS = 300.0

# Consecutive auth failures before the config entry is flagged for reauth in
# the UI. Matches the point at which _reconnection_loop starts its long backoff.
AUTH_FAILURES_BEFORE_REAUTH = 5

# Charge rate limits
MIN_CHARGE_RATE = 6  # Amps — minimum viable EVSE current per IEC 61851
DEFAULT_MAX_CHARGE_RATE = 32  # fallback when live grid capacity is unavailable
# Hard ceiling for the user-settable solar current numbers. The charger reports
# its own grid capacity (50A on the test unit) which can exceed
# DEFAULT_MAX_CHARGE_RATE, so the entities must be able to represent at least
# that much or they clamp their own restored value.
SOLAR_MAX_CURRENT_CEILING = 63

# Solar-surplus (PV diversion) charging
# Assumed single-phase AU mains voltage, used to convert surplus watts to amps.
# Only validated against single-phase chargers; 3-phase installs would need
# this divided across phases.
SOLAR_ASSUMED_VOLTAGE = 230
SOLAR_DEFAULT_POLL_INTERVAL = 60  # seconds between control-loop ticks ("gentle")
SOLAR_DEFAULT_STEP_A = 2  # max amps the loop moves the limit per tick
SOLAR_DEFAULT_BATTERY_PRIORITY_SOC = 80  # % home battery SOC before EV gets surplus

# Debounce windows before pausing/resuming charging on insufficient surplus,
# so passing clouds don't flap the session.
SOLAR_PAUSE_DEBOUNCE_SECONDS = 300
SOLAR_RESUME_DEBOUNCE_SECONDS = 60
