"""UDS (ISO 14229) — SID-Konstanten, NRC-Tabelle, Request/Response-Helfer.

Reine Byte-Logik (kein I/O); Transport kommt aus elm.py. Nur das, was durch
eigene Protokollanalyse am Fahrzeug tatsächlich beobachtet/belegt ist.
"""

from __future__ import annotations

from dataclasses import dataclass


class NegativeResponse(Exception):
    def __init__(self, service: int, nrc: int):
        self.service = service
        self.nrc = nrc
        super().__init__(f"NRC {nrc:#04x} ({nrc_name(nrc)}) auf SID {service:#04x}")


# SIDs, die tatsächlich beobachtet/belegt sind.
SID_DIAGNOSTIC_SESSION_CONTROL = 0x10
SID_ECU_RESET = 0x11
SID_READ_DTC = 0x19
SID_READ_DATA_BY_ID = 0x22
SID_SECURITY_ACCESS = 0x27
SID_ROUTINE_CONTROL = 0x31
SID_WRITE_DATA_BY_ID = 0x2E
SID_TESTER_PRESENT = 0x3E

SESSION_DEFAULT = 0x01
SESSION_EXTENDED = 0x03

RESET_HARD = 0x01
RESET_SOFT = 0x03

# NRC-Tabelle: nur die tatsächlich belegten Codes, nicht die komplette
# ISO-14229-Tabelle erfunden/ergänzt.
_NRC_NAMES = {
    0x11: "serviceNotSupported",
    0x12: "subFunctionNotSupported",
    0x13: "incorrectMessageLengthOrInvalidFormat",
    0x22: "conditionsNotCorrect",
    0x31: "requestOutOfRange",
    0x33: "securityAccessDenied",
    0x35: "invalidKey",
    0x78: "requestCorrectlyReceived-ResponsePending",
}


def nrc_name(code: int) -> str:
    return _NRC_NAMES.get(code, f"unbekannt({code:#04x})")


def is_negative(resp: bytes) -> bool:
    return len(resp) >= 1 and resp[0] == 0x7F


def unwrap_negative(resp: bytes) -> tuple[int, int]:
    """0x7F SID NRC -> (SID, NRC)."""
    if not is_negative(resp):
        raise ValueError("keine Negative Response")
    return resp[1], resp[2]


def check_positive(resp: bytes, expected_sid: int) -> bytes:
    """Prüft `resp[0] == expected_sid + 0x40`; wirft NegativeResponse bei 0x7F.

    Gibt die Nutzdaten nach dem Echo-SID (und ggf. Sub-Funktion) zurück,
    d. h. resp[1:].
    """
    if is_negative(resp):
        sid, nrc = unwrap_negative(resp)
        raise NegativeResponse(sid, nrc)
    if not resp or resp[0] != (expected_sid + 0x40) & 0xFF:
        raise ValueError(f"unerwartete Antwort {resp.hex()} für SID {expected_sid:#04x}")
    return resp[1:]


# --- Request-Builder (reine Bytes, kein Versand) ---------------------------


def req_session_control(session: int) -> bytes:
    return bytes([SID_DIAGNOSTIC_SESSION_CONTROL, session])


def req_ecu_reset(reset_type: int) -> bytes:
    return bytes([SID_ECU_RESET, reset_type])


def req_tester_present(suppress_response: bool = False) -> bytes:
    return bytes([SID_TESTER_PRESENT, 0x80 if suppress_response else 0x00])


def req_read_did(did: int) -> bytes:
    return bytes([SID_READ_DATA_BY_ID, (did >> 8) & 0xFF, did & 0xFF])


def req_security_request_seed(level: int) -> bytes:
    """level: ungerade Subfunction (01/03/05) — es gibt drei Security-Levels."""
    return bytes([SID_SECURITY_ACCESS, level])


def req_security_send_key(level: int, key: bytes) -> bytes:
    return bytes([SID_SECURITY_ACCESS, level + 1]) + key


def req_routine_control(routine_type: int, routine_id: int, params: bytes = b"") -> bytes:
    return bytes([SID_ROUTINE_CONTROL, routine_type, (routine_id >> 8) & 0xFF, routine_id & 0xFF]) + params


def req_read_dtc_by_status_mask(mask: int = 0xFF) -> bytes:
    return bytes([SID_READ_DTC, 0x02, mask])


# --- Response-Parser ---------------------------------------------------------


def parse_read_did(resp: bytes, did: int) -> bytes:
    """62 DIDHi DIDLo <data> -> data; prüft DID-Match (dieselbe Validierung,
    die auch die Referenz-Apps vor der Nutzung einer 22-Antwort durchführen:
    NRC + DID-Match)."""
    payload = check_positive(resp, SID_READ_DATA_BY_ID)
    got_did = (payload[0] << 8) | payload[1]
    if got_did != did:
        raise ValueError(f"DID-Mismatch: erwartet {did:#06x}, bekam {got_did:#06x}")
    return payload[2:]


def parse_speed_eff7(resp: bytes) -> float | None:
    """22 EFF7 @ ESP (0x7D0/0x7D8) -> km/h, oder None wenn > 3000 (ungültig).

    Skala 0,1 km/h, u16 big-endian aus den ersten 2 Datenbytes.
    """
    data = parse_read_did(resp, 0xEFF7)
    raw = int.from_bytes(data[:2], "big")
    if raw > 3000:
        return None
    return raw / 10.0


def parse_security_seed(resp: bytes, level: int) -> bytes:
    """67 <level> <seed> -> seed (roh, Länge je Level/ECU unterschiedlich)."""
    payload = check_positive(resp, SID_SECURITY_ACCESS)
    if not payload or payload[0] != level:
        raise ValueError(f"Security-Access-Level-Mismatch in Antwort {resp.hex()}")
    return payload[1:]


def parse_security_key_accepted(resp: bytes, level: int) -> bool:
    payload = check_positive(resp, SID_SECURITY_ACCESS)
    return bool(payload) and payload[0] == level + 1


@dataclass
class DtcRecord:
    code_bytes: bytes
    status: int


def parse_dtc_report(resp: bytes) -> list[DtcRecord]:
    """59 02 <availMask> [<3B DTC><1B Status>]... -> Liste der Records.

    Reines Byte-Splitting; die Text-Dekodierung (Präfix P/C/B/U, Statusbits)
    sitzt in dtc.py.
    """
    payload = check_positive(resp, SID_READ_DTC)
    if len(payload) < 2 or payload[0] != 0x02:
        raise ValueError(f"unerwartete ReadDTC-Subfunction in {resp.hex()}")
    body = payload[2:]  # payload[1] = DTCStatusAvailabilityMask, hier nicht ausgewertet
    recs = []
    for i in range(0, len(body), 4):
        chunk = body[i : i + 4]
        if len(chunk) < 4:
            break
        recs.append(DtcRecord(code_bytes=chunk[:3], status=chunk[3]))
    return recs
