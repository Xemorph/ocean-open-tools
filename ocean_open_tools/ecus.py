"""ECU-Katalog (39 Einträge) — ermittelt durch eigene Protokollanalyse am
Fahrzeug, nicht neu erraten/geschätzt.

Ecu(name, group, tx, rx) — tx/rx als CAN-IDs in dezimal; hex-Darstellung wird
zur Laufzeit berechnet (z. B. PKC: tx=1954=0x7A2).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Ecu:
    name: str
    group: str
    tx: int
    rx: int

    @property
    def tx_hex(self) -> str:
        return f"{self.tx:03X}"

    @property
    def rx_hex(self) -> str:
        return f"{self.rx:03X}"


ALL: list[Ecu] = [
    Ecu("CMRR_FL", "ADAS", 1940, 1948),         # tx=0x794 rx=0x79C
    Ecu("CMRR_FR", "ADAS", 1922, 1930),         # tx=0x782 rx=0x78A
    Ecu("CMRR_RL", "ADAS", 1942, 1950),         # tx=0x796 rx=0x79E
    Ecu("CMRR_RR", "ADAS", 1959, 1967),         # tx=0x7A7 rx=0x7AF
    Ecu("FCM", "ADAS", 1920, 1928),             # tx=0x780 rx=0x788
    Ecu("Hydra", "ADAS", 1958, 1966),           # tx=0x7A6 rx=0x7AE
    Ecu("MRR", "ADAS", 1921, 1929),             # tx=0x781 rx=0x789
    Ecu("CIM", "BODY", 2003, 2011),             # tx=0x7D3 rx=0x7DB
    Ecu("OHC", "BODY", 1923, 1931),             # tx=0x783 rx=0x78B
    Ecu("PLGM", "BODY", 1955, 1963),            # tx=0x7A3 rx=0x7AB
    Ecu("TRM", "BODY", 1991, 1999),             # tx=0x7C7 rx=0x7CF
    Ecu("EPS", "CHASSIS", 2019, 2027),          # tx=0x7E3 rx=0x7EB
    Ecu("EPS2", "CHASSIS", 2037, 2045),         # tx=0x7F5 rx=0x7FD
    Ecu("SCM", "CHASSIS", 1975, 1983),          # tx=0x7B7 rx=0x7BF
    Ecu("DSCM", "COMFORT", 1956, 1964),         # tx=0x7A4 rx=0x7AC
    Ecu("ECC", "COMFORT", 2032, 2040),          # tx=0x7F0 rx=0x7F8
    Ecu("MFSS", "COMFORT", 1943, 1951),         # tx=0x797 rx=0x79F
    Ecu("PSM", "COMFORT", 1939, 1947),          # tx=0x793 rx=0x79B
    Ecu("PWC_L", "COMFORT", 1925, 1933),        # tx=0x785 rx=0x78D
    Ecu("PWC_R", "COMFORT", 1938, 1946),        # tx=0x792 rx=0x79A
    Ecu("RAC", "COMFORT", 1927, 1935),          # tx=0x787 rx=0x78F
    Ecu("BCM", "CORE", 1985, 1993),             # tx=0x7C1 rx=0x7C9
    Ecu("GW", "CORE", 1974, 1982),              # tx=0x7B6 rx=0x7BE
    Ecu("PKC", "ENTRY", 1954, 1962),            # tx=0x7A2 rx=0x7AA
    Ecu("AMP", "INFOTAINMENT", 1973, 1981),     # tx=0x7B5 rx=0x7BD
    Ecu("ICC", "INFOTAINMENT", 1969, 1977),     # tx=0x7B1 rx=0x7B9
    Ecu("PVIU", "INFOTAINMENT", 1937, 1945),    # tx=0x791 rx=0x799
    Ecu("TBOX", "INFOTAINMENT", 2001, 2009),    # tx=0x7D1 rx=0x7D9
    Ecu("VSP", "INFOTAINMENT", 1990, 1998),     # tx=0x7C6 rx=0x7CE
    Ecu("BMS", "POWERTRAIN", 2017, 2025),       # tx=0x7E1 rx=0x7E9
    Ecu("MCU_F", "POWERTRAIN", 1926, 1934),     # tx=0x786 rx=0x78E
    Ecu("MCU_R", "POWERTRAIN", 2034, 2042),     # tx=0x7F2 rx=0x7FA
    Ecu("PDU", "POWERTRAIN", 2035, 2043),       # tx=0x7F3 rx=0x7FB
    Ecu("VCU", "POWERTRAIN", 1986, 1994),       # tx=0x7C2 rx=0x7CA
    Ecu("ACU", "SAFETY", 1952, 1960),           # tx=0x7A0 rx=0x7A8
    Ecu("ESP", "SAFETY", 2000, 2008),           # tx=0x7D0 rx=0x7D8
    Ecu("iBooster", "SAFETY", 2036, 2044),      # tx=0x7F4 rx=0x7FC
    Ecu("WTC_B", "THERMAL", 2016, 2024),        # tx=0x7E0 rx=0x7E8
    Ecu("WTC_H", "THERMAL", 2018, 2026),        # tx=0x7E2 rx=0x7EA
]

BY_NAME: dict[str, Ecu] = {e.name: e for e in ALL}

assert len(ALL) == 39, "Katalog muss exakt die 39 bekannten Einträge enthalten"


def get(name: str) -> Ecu:
    try:
        return BY_NAME[name]
    except KeyError:
        raise ValueError(f"Unbekanntes ECU-Kürzel: {name!r}") from None


def route(tx: int, rx: int) -> Ecu | None:
    for e in ALL:
        if e.tx == tx and e.rx == rx:
            return e
    return None
