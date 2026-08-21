"""Shared entity base for all Zeekr charger platforms."""

from __future__ import annotations

from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity import EntityDescription
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, STALE_DATA_GRACE_SECONDS
from .coordinator import ZeekrChargerCoordinator


class ZeekrChargerEntity(CoordinatorEntity[ZeekrChargerCoordinator]):
    """Common device_info/unique_id wiring for every Zeekr charger entity."""

    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: ZeekrChargerCoordinator,
        description: EntityDescription,
    ) -> None:
        super().__init__(coordinator)
        self.entity_description = description
        self._attr_unique_id = f"{coordinator.client.serial}_{description.key}"

    @property
    def device_info(self) -> DeviceInfo:
        """Device identity, read live rather than snapshotted.

        This used to be built once in __init__. Platform setup runs right after
        the first refresh, and the charger frequently doesn't answer 0xC1 on
        that first cycle — so every entity registered a device called
        "Wallbox Charger" with no software version, and those values could
        never correct themselves.
        """
        serial = self.coordinator.client.serial
        basic_info = (self.coordinator.data or {}).get("basic_info", {})
        return DeviceInfo(
            identifiers={(DOMAIN, serial)},
            name=f"Zeekr Charger {serial}",
            manufacturer="Zeekr",
            model=basic_info.get("model_number") or "Wallbox Charger",
            serial_number=basic_info.get("charge_point_number") or serial,
            sw_version=basic_info.get("software_version")
            or basic_info.get("p_board_software_version"),
        )

    @property
    def available(self) -> bool:
        """Available while connected, and through a bounded outage.

        The charger drops its BLE link routinely and recovers on its own, so
        failing on the first missed cycle would make every entity flicker.
        Staying available forever was the opposite mistake: a charger that was
        powered off looked perfectly healthy. Track the coordinator's own
        grace window instead — inside it we are still serving last-known data
        deliberately, outside it the coordinator has already failed.
        """
        if self.coordinator.last_update_success:
            return True
        return self.coordinator.seconds_since_good_poll <= STALE_DATA_GRACE_SECONDS
