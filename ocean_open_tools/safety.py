"""Schreib-Sicherheitsinterlocks — eigene, konservative Guards, damit dieses
Toolkit beim Schreiben/Reset nicht großzügiger ist als bekannte Referenz-Apps.

Read-only ist hier immer erlaubt; jede MUTATING-Aktion muss durch
`require_safe_to_mutate()` laufen, bevor ein schreibender UDS-Request raus geht.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from . import uds
from .ecus import get as get_ecu

# Genau diese Aktionen gelten als "mutating".
MUTATING_ACTIONS = frozenset(
    {"WINDOW_SESSION", "VCU_RESET", "PKC_RESET", "TBOX_RESET", "FAN", "CLEAR_ALL"}
)

GEAR_PARK = 1
SPEED_MAX_AGE_S = 2.0
GEAR_TTL_S = 15.0


class SafetyError(Exception):
    pass


class Transport:
    """Minimales Protokoll, das elm.ElmClient erfüllt (für Tests mockbar)."""

    def request(self, ecu_name: str, data: bytes, timeout: float = 5.0) -> bytes:  # pragma: no cover
        raise NotImplementedError


@dataclass
class SafetyGuard:
    """Liest Geschwindigkeit (ESP, 22 EFF7) und Gang (ICC, DID 0x0519) frisch
    nach und verifiziert laufend.

    is_charging: muss vom Aufrufer bereitgestellt werden — es ist keine
    einzelne Lade-Erkennungs-DID bekannt, die das zuverlässig genug anzeigt.
    Fail-safe-Default: wenn kein Hook übergeben wird, wird IMMER "lädt" an-
    genommen (blockiert mutating Actions), bis der Aufrufer es widerlegt.
    TODO: offene Frage, s. README "Offene Fragen".
    """

    transport: Transport
    is_charging: Callable[[], bool] | None = None

    def _speed_zero_and_fresh(self) -> bool:
        esp = get_ecu("ESP")
        t0 = time.monotonic()
        resp = self.transport.request(esp.name, uds.req_read_did(0xEFF7))
        speed = uds.parse_speed_eff7(resp)
        t1 = time.monotonic()
        return speed == 0.0 and (t1 - t0) <= SPEED_MAX_AGE_S

    def _gear_is_park(self) -> bool:
        icc = get_ecu("ICC")
        resp = self.transport.request(icc.name, uds.req_read_did(0x0519))
        gear = uds.parse_read_did(resp, 0x0519)
        return len(gear) >= 1 and gear[0] == GEAR_PARK

    def check(self, action: str) -> None:
        """Wirft SafetyError, wenn `action` (mutating) jetzt nicht sicher ist."""
        if action not in MUTATING_ACTIONS:
            return  # read-only: immer erlaubt
        if self.is_charging is None or self.is_charging():
            raise SafetyError(
                "Ladung nicht ausgeschlossen (kein is_charging-Hook oder Hook meldet True) "
                "— mutating Actions blockiert."
            )
        if not self._gear_is_park():
            raise SafetyError("Fresh Park gear required")
        if not self._speed_zero_and_fresh():
            raise SafetyError("Fresh exact-zero speed unavailable")

    def require_reset_confirmed(self, resp: bytes, reset_type: int) -> None:
        """Reset-Antwort muss 51 01 (hard) bzw. 51 03 (soft) sein."""
        try:
            payload = uds.check_positive(resp, uds.SID_ECU_RESET)
        except uds.NegativeResponse as e:
            raise SafetyError(f"Reset abgelehnt: {e}") from e
        if not payload or payload[0] != reset_type:
            raise SafetyError(
                "Reset completion is unconfirmed. No unlock or retry was attempted."
            )
