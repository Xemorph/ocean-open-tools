"""BCM-Fenster-Pfad (0x27, eigenes Schema) — LOKAL signierbar, sobald ein
eigenes Credential vorliegt.

Dieses Modul deckt NUR das eigentliche lokale Signieren ab (`sign_seed()`).
Die Beschaffung des benötigten EC-P-256-Credentials selbst ist nicht
Bestandteil dieses Toolkits — dafür wird die OceanRider-App verwendet.
`pkcs8_private_key` ist einfach der private Schlüssel, den man von dort
erhält (als PKCS8/DER).
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

SCOPE = "BCM-Level1"


# --- Die eigentliche Seed->Key-Berechnung (Kernstück) -----------------------


def der_to_raw(sig: bytes) -> bytes:
    """ASN.1 SEQUENCE{INT r, INT s} -> 64 B R||S (das vom ECU erwartete Format)."""
    assert sig[0] == 0x30
    i, out = 2, b""
    for _ in range(2):
        assert sig[i] == 0x02
        n = sig[i + 1]
        body = sig[i + 2 : i + 2 + n]
        if n > 33 and body[0] == 0:
            body = body[1:]
        out += body.rjust(32, b"\0")
        i += 2 + n
    return out


def sign_seed(pkcs8_private_key: bytes, seed: bytes) -> bytes:
    """seed (16 B aus 67 01) -> 64 B Key für 27 02. `pkcs8_private_key` ist
    das eigene, über die OceanRider-App beschaffte EC-P-256-Credential."""
    if len(seed) != 16:
        raise ValueError("Invalid BCM challenge (muss exakt 16 Byte sein)")
    key = serialization.load_der_private_key(pkcs8_private_key, password=None)
    sig_der = key.sign(seed, ec.ECDSA(hashes.SHA256()))
    return der_to_raw(sig_der)
