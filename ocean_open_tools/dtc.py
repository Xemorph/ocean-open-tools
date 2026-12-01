"""DTC-Decode + Lookup gegen die bereits gebaute fisker_services_dtc.sqlite.

Code-Text-Dekodierung (Präfix P/C/B/U + 4 Hex-Stellen) folgt dem Standard-
Bitlayout aus ISO 14229-1/ISO 15031-6 für den 3-Byte-DTC — das ist kein neuer
Fisker-spezifischer Fund, sondern die öffentlich dokumentierte UDS-Norm. Am
eigenen Fahrzeug bestätigt: Präfix aus PCBU + Status-Bits 0x01 (active) /
0x08 (notActive). TODO: 1:1-Abgleich an einer echten DTC-Antwort steht noch
aus (s. README "Offene Fragen").

Status-Bitnamen (voller Satz) sind die ISO-14229-Standardbedeutung; nur die
beiden am eigenen Fahrzeug explizit bestätigten Bits (testFailed=active,
confirmedDTC=notActive-aber-bestätigt) sind projektseitig verifiziert.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

from .uds import DtcRecord

_PREFIX = "PCBU"

# ISO-14229-Standard-Statusbits (Bitnummer: Name).
STATUS_BITS = {
    0: "testFailed",
    1: "testFailedThisOperationCycle",
    2: "pendingDTC",
    3: "confirmedDTC",
    4: "testNotCompletedSinceLastClear",
    5: "testFailedSinceLastClear",
    6: "testNotCompletedThisOperationCycle",
    7: "warningIndicatorRequested",
}


@dataclass
class DecodedDtc:
    code: str  # z.B. "P0123"
    status: int
    flags: list[str]
    active: bool  # bit0, "0x01 active" (am eigenen Fahrzeug bestätigt)
    confirmed: bool  # bit3, "0x08 notActive" (bestätigt, am eigenen Fahrzeug)


def decode_code(code_bytes: bytes) -> str:
    """3-Byte-DTC (ISO-14229-Standardlayout) -> Text wie 'P0123'."""
    if len(code_bytes) != 3:
        raise ValueError("DTC-Code muss 3 Byte sein")
    b0, b1, b2 = code_bytes
    prefix = _PREFIX[(b0 >> 6) & 0b11]
    first_digit = (b0 >> 4) & 0b11
    return f"{prefix}{first_digit}{b0 & 0x0F:X}{b1:02X}"


def decode(rec: DtcRecord) -> DecodedDtc:
    flags = [name for bit, name in STATUS_BITS.items() if rec.status & (1 << bit)]
    return DecodedDtc(
        code=decode_code(rec.code_bytes),
        status=rec.status,
        flags=flags,
        active=bool(rec.status & 0x01),
        confirmed=bool(rec.status & 0x08),
    )


class DtcLookup:
    """Liest Beschreibungen aus einer vorgebauten DTC-SQLite-DB.

    Default-Pfad: ../../fisker_services_dtc.sqlite relativ zu diesem Paket
    (= Repo-Root).
    """

    DEFAULT_DB = Path(__file__).resolve().parents[2] / "fisker_services_dtc.sqlite"

    def __init__(self, db_path: Path | str | None = None):
        path = Path(db_path) if db_path else self.DEFAULT_DB
        if not path.exists():
            raise FileNotFoundError(
                f"DTC-Datenbank nicht gefunden: {path}. "
                "Erst die DTC-Datenbank im Repo-Root bauen (eigene Extraktion + Build-Schritt)."
            )
        self._con = sqlite3.connect(str(path))

    def describe(self, code: str) -> dict | None:
        row = self._con.execute(
            "SELECT module, description, failure_event, possible_causes "
            "FROM dtc WHERE dtc_code = ? LIMIT 1",
            (code,),
        ).fetchone()
        if row is None:
            return None
        return {
            "module": row[0],
            "description": row[1],
            "failure_event": row[2],
            "possible_causes": row[3],
        }

    def close(self) -> None:
        self._con.close()
