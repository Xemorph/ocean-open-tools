"""PKC-Signatur-VERIFIKATION (Level 1) — bewusst ohne sign()-Funktion.

Der Public Key wurde aus zwei unabhängigen, am echten Fahrzeug validierten
(Seed, Signatur)-Paaren rekonstruiert. Das erlaubt NUR die Prüfung, ob eine
Signatur zu einem Seed passt — NICHT das eigenständige Erzeugen neuer
Signaturen (ECDLP gilt für P-256 als praktisch unlösbar).

Wer tatsächlich signieren will/muss, braucht einen eigenen autorisierten Weg
(z. B. den eigenen Fahrzeug-/Account-Zugang) — das baut dieses Toolkit bewusst
nicht nach. `signers/bcm_local.py` deckt nur den separaten BCM-Fenster-Pfad ab,
der mit einem eigenen Credential lokal signierbar ist.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.exceptions import InvalidSignature

# Unkomprimiert, 04 || X || Y.
PKC_LEVEL1_PUBLIC_KEY_HEX = (
    "042648a61887a1a03ac717398c47f6a58afad1f607fcb8714588ed754942d0f3fb"
    "4ab5a3abdc90d3a6b85ca223904013463fff77d31a86d4771b81dea29921d2a7"
)


def load_pkc_public_key(hex_point: str = PKC_LEVEL1_PUBLIC_KEY_HEX) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(hex_point))


def verify(seed: bytes, signature_raw64: bytes, public_key: ec.EllipticCurvePublicKey | None = None) -> bool:
    """signature_raw64: 64 Byte raw R||S (wie vom Signing-Dienst/der ECU geliefert).
    Nachricht = SHA-256(seed) — Hash wird hier intern per ec.ECDSA(SHA256)
    nochmal auf `seed` angewendet (cryptography hasht selbst), NICHT doppelt gehasht."""
    if len(signature_raw64) != 64:
        raise ValueError("Signatur muss 64 Byte (raw R||S) sein")
    r = int.from_bytes(signature_raw64[:32], "big")
    s = int.from_bytes(signature_raw64[32:], "big")
    der_sig = encode_dss_signature(r, s)
    pub = public_key or load_pkc_public_key()
    try:
        pub.verify(der_sig, seed, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
