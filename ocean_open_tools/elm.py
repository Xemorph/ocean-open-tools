"""ELM327-AT-Client über Bluetooth-Classic-SPP (vLinker FD/MC als virtueller
COM-Port). AT-Set und Ablauf wie am eigenen Fahrzeug beobachtet.

pyserial ist ein echtes Laufzeit-Dependency nur für diese Datei — reine
Logik-Module (isotp/uds/dtc/ecus) brauchen es nicht und sind ohne Hardware
testbar.
"""

from __future__ import annotations

import time

from . import isotp

try:
    import serial  # pyserial
except ImportError:  # pragma: no cover
    serial = None  # Hardware-Zugriff erst bei Nutzung nötig, nicht beim Import.

from .ecus import Ecu


class ElmError(Exception):
    pass


class ElmClient:
    """Dünner AT-Wrapper. Verbindung bleibt Verantwortung des Aufrufers
    (COM-Port des gepairten vLinker, z. B. "COM5")."""

    PROMPT = b">"

    def __init__(self, port: str, baudrate: int = 115200, timeout: float = 5.0):
        if serial is None:
            raise ElmError("pyserial nicht installiert (siehe requirements.txt)")
        self._ser = serial.Serial(port, baudrate=baudrate, timeout=timeout)

    def close(self) -> None:
        self._ser.close()

    # --- AT-Ebene -----------------------------------------------------------

    def _write_line(self, line: str) -> None:
        self._ser.write(line.encode("ascii") + b"\r")

    def _read_until_prompt(self, timeout: float) -> list[str]:
        deadline = time.monotonic() + timeout
        buf = bytearray()
        while time.monotonic() < deadline:
            chunk = self._ser.read(self._ser.in_waiting or 1)
            if chunk:
                buf += chunk
                if self.PROMPT in buf:
                    break
        text = buf.decode("ascii", errors="replace")
        lines = [ln.strip() for ln in text.replace(">", "\n").splitlines()]
        return [ln for ln in lines if ln]

    def at(self, cmd: str, timeout: float = 5.0, optional: bool = False) -> list[str]:
        """Sendet ein AT-Kommando (ohne 'AT'-Präfix in `cmd`, z. B. 'SH7A2').
        Jede Antwort muss OK sein, außer `optional=True` (Feature-Detection,
        '?' erlaubt)."""
        self._write_line("AT" + cmd)
        lines = self._read_until_prompt(timeout)
        if not optional and (not lines or lines[-1] not in ("OK",)):
            raise ElmError(f"AT{cmd} nicht OK: {lines}")
        return lines

    def setup(self) -> None:
        """Einmaliges Basis-Setup: Reset, Protokoll 6 erzwingen, Header an."""
        self.at("Z", timeout=3.0, optional=True)
        self.at("E0")
        self.at("H1")
        self.at("SP6")
        dpn = self.at("DPN", optional=True)
        if not dpn or dpn[-1].strip("A") != "6":
            raise ElmError(f"Adapter nicht auf Protokoll 6 (ISO 15765-4 CAN-FD): {dpn}")

    def select(self, ecu: Ecu) -> None:
        """Physische Adressierung auf eine ECU (ATSH<tx> / ATCRA<rx>)."""
        self.at(f"SH{ecu.tx_hex}")
        self.at(f"CRA{ecu.rx_hex}")

    def select_functional(self, tx_hex: str) -> None:
        """Funktionelle Adressierung (z. B. 0x7DF-Clear), RX-Filter aus."""
        self.at(f"SH{tx_hex}")
        self.at("CRA")  # kahl = Filter aus

    # --- UDS-Transport (ISO-TP) ---------------------------------------------

    def _send_hex_frame(self, frame: bytes) -> None:
        self._write_line(frame.hex().upper())

    def _parse_response_lines(self, lines: list[str]) -> bytes:
        """Verarbeitet die rohen ELM-Antwortzeilen zu einer zusammengesetzten
        UDS-Payload. Einzelne Hex-Zeile = <ID 3hex><PCI+Data>; FC-Zeilen werden
        hier nicht erwartet (reine Response-Lektüre ohne eigenes Multi-Frame-Senden)."""
        reasm = isotp.Reassembler()
        payload = None
        for ln in lines:
            ln = ln.strip()
            if not ln or ln in ("OK",):
                continue
            if ln in ("NO DATA", "STOPPED", "BUS ERROR", "CAN ERROR", "BUFFER FULL", "?"):
                raise ElmError(f"Adapter-/Bus-Fehler: {ln}")
            raw = bytes.fromhex(ln)
            can_data = raw[3:]  # 3 Hex-Zeichen CAN-ID überspringen (Header an)
            done, msg = reasm.feed(can_data)
            if done:
                payload = msg
        if payload is None:
            raise ElmError(f"keine vollständige UDS-Antwort in: {lines}")
        return payload

    def request(self, ecu_or_name, data: bytes, timeout: float = 8.0) -> bytes:
        """Sendet einen UDS-Request (SF oder FF/CF via isotp.build_frames) an
        `ecu_or_name` (Ecu-Objekt oder Name aus ecus.py) und liefert die
        zusammengesetzte Antwort-Payload.

        NRC 0x78 (pending) wird hier NICHT automatisch weiter gewartet
        (begrenztes Warten, max ~20s bounded beobachtet) — Aufrufer soll bei
        Bedarf selbst erneut lesen; das bleibt bewusst explizit statt versteckt.
        """
        from .ecus import get as get_ecu

        ecu = ecu_or_name if isinstance(ecu_or_name, Ecu) else get_ecu(ecu_or_name)
        self.select(ecu)

        frames = isotp.build_frames(data)
        if len(frames) > 1:
            raise ElmError(
                "Mehrframe-Requests (>7 Byte) sind hier nicht automatisiert "
                "(Flow-Control-Pacing) — bisher nur für 27 02 (BCM-Key) "
                "gebraucht; siehe signers/bcm_local.py für den dokumentierten Ablauf."
            )
        self._send_hex_frame(frames[0])
        lines = self._read_until_prompt(timeout)
        return self._parse_response_lines(lines)
