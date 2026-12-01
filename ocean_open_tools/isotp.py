"""ISO-TP (ISO 15765-2) Framing — reine Byte-Logik, kein I/O.

Format: Hex-Zeile (UDS) = <ID(3 hex)><LenByte><Data>; SF high-nibble 0, FF
high-nibble 1, CF high-nibble 2 (ELM327-AT-Dialekt mit Header an).

WICHTIG (Abweichung vom ISO-15765-2-Standard): der beobachtete vLinker-Adapter
interpretiert STmin-Werte <=0x7F als MIKROsekunden, nicht wie der Standard als
Millisekunden. Das ist hier bewusst 1:1 so übernommen (nicht "korrigiert"),
weil es der real beobachtete Vendor-Dialekt ist, gegen den getimed wird.
"""

from __future__ import annotations

from dataclasses import dataclass


class IsoTpError(ValueError):
    pass


def _pci_type(first_byte: int) -> str:
    n = first_byte >> 4
    return {0: "SF", 1: "FF", 2: "CF", 3: "FC"}.get(n, "?")


def build_frames(payload: bytes, pad: int = 0x00) -> list[bytes]:
    """UDS-Payload -> Liste von 8-Byte-CAN-Frames (SF oder FF+CF)."""
    n = len(payload)
    if n == 0:
        raise IsoTpError("leere Payload")
    if n <= 7:
        frame = bytes([n]) + payload
        return [frame.ljust(8, bytes([pad]))]

    if n > 4095:
        raise IsoTpError(f"Payload zu lang für ISO-TP (12-Bit-Länge): {n} Bytes")

    frames = []
    ff_pci = bytes([0x10 | (n >> 8), n & 0xFF])
    frames.append((ff_pci + payload[:6]).ljust(8, bytes([pad])))

    rest = payload[6:]
    seq = 1
    for i in range(0, len(rest), 7):
        chunk = rest[i : i + 7]
        cf = bytes([0x20 | (seq & 0x0F)]) + chunk
        frames.append(cf.ljust(8, bytes([pad])))
        seq += 1
    return frames


@dataclass
class FlowControl:
    block_size: int
    stmin_us: int


def parse_flow_control(data: bytes) -> FlowControl:
    """Flow-Control-Zeile (3 Byte Nutzdaten: 30 BS STmin) -> (BlockSize, STmin in µs).

    STmin-Skala wie im vLinker beobachtet: <=0x7F -> µs direkt;
    0xF1..0xF9 -> (v-0xF0)*100 µs; alles andere ungültig.
    """
    if len(data) < 3 or _pci_type(data[0]) != "FC":
        raise IsoTpError(f"keine Flow-Control-Zeile: {data.hex()}")
    bs = data[1]
    st = data[2]
    if st <= 0x7F:
        stmin_us = st
    elif 0xF1 <= st <= 0xF9:
        stmin_us = (st - 0xF0) * 100
    else:
        raise IsoTpError(f"ungültiger STmin-Wert: {st:#x}")
    return FlowControl(block_size=bs, stmin_us=stmin_us)


# Minimaler beobachteter Taktabstand des vLinker, unabhängig von der
# ausgehandelten STmin ("effective separationNanos = max(20_600_000, …)").
MIN_SEPARATION_NS = 20_600_000


def effective_separation_ns(stmin_us: int) -> int:
    return max(MIN_SEPARATION_NS, stmin_us * 1000)


class Reassembler:
    """Baut eine ISO-TP-Nachricht aus einzelnen eingehenden CAN-Frames zusammen.

    Nutzung: feed() pro empfangenem Frame (volle 8 Byte oder weniger bei SF);
    liefert (True, message) wenn vollständig, sonst (False, None).
    Prüft bei CF die fortschreitende Sequenznummer.
    """

    def __init__(self) -> None:
        self._expected_len: int | None = None
        self._buf = bytearray()
        self._next_seq: int | None = None

    def feed(self, frame: bytes) -> tuple[bool, bytes | None]:
        if not frame:
            raise IsoTpError("leerer Frame")
        kind = _pci_type(frame[0])
        if kind == "SF":
            length = frame[0] & 0x0F
            data = frame[1 : 1 + length]
            if len(data) != length:
                raise IsoTpError("SF kürzer als angegeben")
            return True, bytes(data)
        if kind == "FF":
            length = ((frame[0] & 0x0F) << 8) | frame[1]
            self._expected_len = length
            self._buf = bytearray(frame[2:8])
            self._next_seq = 1
            return False, None
        if kind == "CF":
            if self._expected_len is None or self._next_seq is None:
                raise IsoTpError("CF ohne vorausgehenden FF")
            seq = frame[0] & 0x0F
            if seq != self._next_seq:
                raise IsoTpError(f"CF-Sequenzfehler: erwartet {self._next_seq}, bekam {seq}")
            self._buf += frame[1:8]
            self._next_seq = (self._next_seq + 1) & 0x0F
            if len(self._buf) >= self._expected_len:
                msg = bytes(self._buf[: self._expected_len])
                self._expected_len = None
                self._next_seq = None
                return True, msg
            return False, None
        raise IsoTpError(f"unbekannter PCI-Typ in Frame {frame.hex()}")
