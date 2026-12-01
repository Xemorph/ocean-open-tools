"""Nutzt zwei echte, am Fahrzeug validierte (Seed, Signatur)-Paare als
Testvektoren — keine erfundenen Daten."""

from ocean_open_tools.signers.pkc_verify import verify

SEED_A = bytes.fromhex("3A47E5E9D038BD55A6245498AEFFB9F6")
SIG_A = bytes.fromhex(
    "c41be6a12f4d472b4faff59bc6d48579110b8eb87a92ef1f30564d4f67bc8d43"
    "44f2be1d8ee48cceff08a54ceee1ca5ccd69227f60fdc119e1281bc94da5e194"
)

SEED_B = bytes.fromhex("BFB98F52D5AA64945B9FFE873E4F15D7")
SIG_B = bytes.fromhex(
    "3f9f7352ccc2ca17640ab92e7b9ae2c5ef15240e865a267716075a2b7cfefc4"
    "762f37b22d22204240dfa0c295cc73a227bff5dd4ea45136a75b3f5a161ba61fe"
)


def test_seed_a_verifies():
    assert len(SEED_A) == 16 and len(SIG_A) == 64
    assert verify(SEED_A, SIG_A) is True


def test_seed_b_verifies():
    assert len(SEED_B) == 16 and len(SIG_B) == 64
    assert verify(SEED_B, SIG_B) is True


def test_tampered_signature_fails():
    tampered = bytearray(SIG_A)
    tampered[0] ^= 0xFF
    assert verify(SEED_A, bytes(tampered)) is False


def test_wrong_seed_fails():
    assert verify(SEED_B, SIG_A) is False
