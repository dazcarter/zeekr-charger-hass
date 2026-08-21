"""Unit tests for the BLE transport and session layer.

ble_client.py holds the reconnection state machine, request/response
correlation and the opcode heuristics — the parts most likely to break a live
charger and the parts that were previously untested. Bleak and Home Assistant
are stubbed so this runs on a bare Python install:

    python tests/test_ble_client.py
"""

from __future__ import annotations

import asyncio
import importlib.util
import os
import sys
import types
import unittest

_PKG_DIR = os.path.join(
    os.path.dirname(__file__), "..", "custom_components", "zeekr_charger"
)


class FakeBleakClient:
    """Records writes; notifications are injected by the test."""

    instances: list["FakeBleakClient"] = []

    def __init__(self, *args, **kwargs):
        self.is_connected = True
        self.writes: list[bytes] = []
        self.notify_handlers: dict[str, object] = {}
        self.disconnect_calls = 0
        FakeBleakClient.instances.append(self)

    async def write_gatt_char(self, char, data, response=False):
        self.writes.append(bytes(data))

    async def start_notify(self, char, handler):
        self.notify_handlers[char] = handler

    async def disconnect(self):
        self.disconnect_calls += 1
        self.is_connected = False


def _load_module_under_stubs():
    """Load ble_client with Bleak and Home Assistant replaced by stubs."""
    ha = types.ModuleType("homeassistant")
    core = types.ModuleType("homeassistant.core")
    components = types.ModuleType("homeassistant.components")
    bluetooth = types.ModuleType("homeassistant.components.bluetooth")

    class HomeAssistant:
        pass

    core.HomeAssistant = HomeAssistant
    core.callback = lambda fn: fn
    bluetooth.async_discovered_service_info = lambda hass, connectable=True: []
    bluetooth.async_ble_device_from_address = lambda hass, addr, connectable=True: None
    components.bluetooth = bluetooth
    ha.core = core
    ha.components = components
    sys.modules["homeassistant"] = ha
    sys.modules["homeassistant.core"] = core
    sys.modules["homeassistant.components"] = components
    sys.modules["homeassistant.components.bluetooth"] = bluetooth

    bleak = types.ModuleType("bleak")
    bleak.BleakClient = FakeBleakClient
    backends = types.ModuleType("bleak.backends")
    device = types.ModuleType("bleak.backends.device")

    class BLEDevice:
        def __init__(self, address="AA:BB:CC:DD:EE:FF"):
            self.address = address
            self.details = {}

    device.BLEDevice = BLEDevice
    backends.device = device
    bleak.backends = backends
    sys.modules["bleak"] = bleak
    sys.modules["bleak.backends"] = backends
    sys.modules["bleak.backends.device"] = device

    retry = types.ModuleType("bleak_retry_connector")

    async def establish_connection(cls, dev, name, **kwargs):
        await asyncio.sleep(0.01)  # make the race in test_force_reconnect real
        return cls()

    retry.establish_connection = establish_connection
    sys.modules["bleak_retry_connector"] = retry

    pkg = types.ModuleType("zc")
    pkg.__path__ = [os.path.abspath(_PKG_DIR)]
    sys.modules["zc"] = pkg
    for name in ("const", "protocol", "ble_client"):
        spec = importlib.util.spec_from_file_location(
            f"zc.{name}", os.path.join(_PKG_DIR, f"{name}.py")
        )
        module = importlib.util.module_from_spec(spec)
        sys.modules[f"zc.{name}"] = module
        spec.loader.exec_module(module)

    return (
        sys.modules["zc.ble_client"],
        sys.modules["zc.protocol"],
        sys.modules["zc.const"],
        BLEDevice,
    )


ble_client, protocol, const, BLEDevice = _load_module_under_stubs()
OPC = protocol.OPC
TOKEN = bytes(range(8))


def run(coro):
    return asyncio.run(coro)


def build_client(connected=True):
    """A client wired to a fake, already-authenticated session."""
    client = ble_client.ZeekrBleClient(hass=object(), address="AA:BB:CC:DD:EE:FF",
                                       serial="EC0000XX")
    client._client = FakeBleakClient()
    client._connected = connected
    client._token = TOKEN
    return client


def response_frame(opcode, payload=b"\x01", status=0):
    """Build a well-formed 0xAA response the reassembler will accept."""
    header = bytes([status, 0x00, len(payload) & 0xFF, (len(payload) >> 8) & 0xFF, 0x00])
    frame = bytearray([protocol.SOF_RESPONSE, opcode])
    frame.extend(header)
    frame.append(0x00)
    frame.extend(TOKEN)
    frame.extend(payload)
    return bytes(frame)


class TestRequestResponse(unittest.TestCase):
    def test_response_resolves_the_waiting_request(self):
        client = build_client()

        async def scenario():
            task = asyncio.create_task(client._request(OPC.QUERY_CHARGE_MODE, b"\x01"))
            await asyncio.sleep(0)  # let the request register its future
            client._notification_handler(1, bytearray(
                response_frame(OPC.QUERY_CHARGE_MODE, b"\x02")))
            return await task

        result = run(scenario())
        self.assertIsNotNone(result)
        self.assertEqual(result[0], b"\x02")

    def test_timeout_returns_none_not_an_exception(self):
        client = build_client()
        result = run(client._request(OPC.QUERY_CHARGE_MODE, b"\x01", timeout=0.05))
        self.assertIsNone(result)

    def test_nudge_without_a_token_times_out_cleanly(self):
        """A teardown mid-request must not raise TypeError out of the poll.

        cmd_heartbeat(None) raises on len(None); that escaped _request (which
        only caught TimeoutError and RuntimeError) and killed the whole cycle.
        """
        client = build_client()

        async def scenario():
            task = asyncio.create_task(
                client._request(OPC.QUERY_CHARGE_MODE, b"\x01", timeout=0.3))
            await asyncio.sleep(0)
            client._token = None  # simulate a teardown landing mid-flight
            return await task

        self.assertIsNone(run(scenario()))


class TestOpcodeHeuristics(unittest.TestCase):
    def test_never_answered_opcode_is_retired(self):
        client = build_client()
        for _ in range(ble_client.UNSUPPORTED_TIMEOUT_THRESHOLD):
            client._note_opcode_timeout(0xA9, 1.0)
        self.assertIn(0xA9, client._unsupported_opcodes)

    def test_proven_opcode_is_rested_not_retired(self):
        """An opcode that has answered is supported by definition.

        It must never be retired (retired opcodes are never sent, so it could
        never prove itself again) but it must not be re-asked every cycle at
        full timeout cost either.
        """
        client = build_client()
        client._opcodes_ever_answered.add(0xE0)
        for _ in range(ble_client.UNSUPPORTED_TIMEOUT_THRESHOLD + 2):
            client._note_opcode_timeout(0xE0, 1.0)
        self.assertNotIn(0xE0, client._unsupported_opcodes)
        self.assertIn(0xE0, client._opcode_backoff_until)

    def test_resting_opcode_is_skipped(self):
        client = build_client()
        client._opcodes_ever_answered.add(0xE0)
        client._note_opcode_timeout(0xE0, 1.0)
        writes_before = len(client._client.writes)
        self.assertIsNone(run(client._request(0xE0, b"\x01", timeout=0.05)))
        self.assertEqual(len(client._client.writes), writes_before,
                         "a resting opcode must not go out on the wire")


class TestLateResponses(unittest.TestCase):
    def test_late_response_is_cached_and_consumed(self):
        client = build_client()
        client._notification_handler(1, bytearray(response_frame(0xE6, b"\x05")))
        self.assertIn(0xE6, client._late_responses)
        result = run(client._request(0xE6, b"\x01", timeout=0.05))
        self.assertEqual(result[0], b"\x05")
        self.assertNotIn(0xE6, client._late_responses, "must be consumed on read")

    def test_expired_late_response_is_not_served(self):
        client = build_client()
        client._late_responses[0xE6] = (
            __import__("time").time() - const.LATE_RESPONSE_MAX_AGE - 10,
            b"\x05",
            b"",
        )
        self.assertIsNone(run(client._request(0xE6, b"\x01", timeout=0.05)))


class TestSessionState(unittest.TestCase):
    def test_teardown_clears_per_session_state(self):
        """Nothing from a dead session may leak into the next one."""
        client = build_client()
        client._late_responses[0xE6] = (9e9, b"\x05", b"")
        client._reassembler.feed(1, b"\xaa\xb5")  # partial frame left buffered
        client._opcode_backoff_until[0xE0] = 9e9
        run(client._teardown_client())
        self.assertEqual(client._late_responses, {})
        self.assertEqual(client._reassembler._buffers, {})
        self.assertEqual(client._pending_responses, {})
        self.assertEqual(client._opcode_backoff_until, {})
        self.assertIsNone(client._token)

    def test_force_reconnect_does_not_race_the_backoff_loop(self):
        """Two concurrent connects would orphan a live BleakClient.

        The charger has one BLE slot; whichever attempt lost the race used to
        be overwritten in self._client while still connected, and never closed.
        """
        client = build_client()
        FakeBleakClient.instances.clear()
        client._discovered_address = "AA:BB:CC:DD:EE:FF"
        client._resolve_ble_device = lambda addr: BLEDevice()

        async def fake_auth():
            client._token = TOKEN
            return True

        client._authenticate = fake_auth

        async def scenario():
            await asyncio.gather(
                client._establish_session(),
                client._establish_session(),
                client.force_reconnect(),
            )

        run(scenario())
        live = [c for c in FakeBleakClient.instances
                if c.is_connected and c is not client._client]
        self.assertEqual(live, [], "a connected client was orphaned")


class TestRedaction(unittest.TestCase):
    def test_wifi_frame_body_is_redacted(self):
        frame = response_frame(OPC.QUERY_WIFI_STATUS, b"\x02mynet\nhunter22\x03")
        out = ble_client._redact_frame(frame)
        self.assertIn("redacted", out)
        self.assertNotIn("hunter22", bytes.fromhex(
            out.split("<")[0]).decode("latin-1"))

    def test_other_frames_are_not_redacted(self):
        frame = response_frame(OPC.QUERY_CHARGE_MODE, b"\x02")
        self.assertEqual(ble_client._redact_frame(frame), frame.hex().upper())


if __name__ == "__main__":
    unittest.main(verbosity=2)
