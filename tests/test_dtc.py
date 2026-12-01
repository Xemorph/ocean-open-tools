from ocean_open_tools import dtc
from ocean_open_tools.uds import DtcRecord


def test_decode_code_p0123():
    assert dtc.decode_code(bytes([0x01, 0x23, 0x45])) == "P0123"


def test_decode_code_prefixes():
    assert dtc.decode_code(bytes([0x00, 0x00, 0x00]))[0] == "P"
    assert dtc.decode_code(bytes([0x40, 0x00, 0x00]))[0] == "C"
    assert dtc.decode_code(bytes([0x80, 0x00, 0x00]))[0] == "B"
    assert dtc.decode_code(bytes([0xC0, 0x00, 0x00]))[0] == "U"


def test_decode_flags_active_and_confirmed():
    rec = DtcRecord(code_bytes=bytes([0x01, 0x23, 0x45]), status=0x01 | 0x08)
    d = dtc.decode(rec)
    assert d.active is True
    assert d.confirmed is True
    assert "testFailed" in d.flags
    assert "confirmedDTC" in d.flags


def test_decode_no_flags():
    rec = DtcRecord(code_bytes=bytes([0x01, 0x23, 0x45]), status=0x00)
    d = dtc.decode(rec)
    assert d.active is False
    assert d.confirmed is False
    assert d.flags == []
