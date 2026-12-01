import pytest

from ocean_open_tools import uds


def test_check_positive_ok():
    resp = bytes([0x62, 0xEF, 0xF7, 0x01, 0x23])
    assert uds.check_positive(resp, uds.SID_READ_DATA_BY_ID) == bytes([0xEF, 0xF7, 0x01, 0x23])


def test_check_positive_negative_response_raises():
    resp = bytes([0x7F, 0x27, 0x33])
    with pytest.raises(uds.NegativeResponse) as exc:
        uds.check_positive(resp, uds.SID_SECURITY_ACCESS)
    assert exc.value.nrc == 0x33


def test_parse_speed_eff7_valid():
    # 62 EF F7 + u16BE speed = 0 (0.0 km/h)
    resp = bytes([0x62, 0xEF, 0xF7, 0x00, 0x00])
    assert uds.parse_speed_eff7(resp) == 0.0


def test_parse_speed_eff7_out_of_range_is_none():
    resp = bytes([0x62, 0xEF, 0xF7, 0xFF, 0xFF])
    assert uds.parse_speed_eff7(resp) is None


def test_parse_dtc_report():
    # 59 02 <availMask> <3B code><1B status> x2
    resp = bytes([0x59, 0x02, 0xFF, 0x01, 0x23, 0x45, 0x01, 0x82, 0x00, 0x11, 0x08])
    recs = uds.parse_dtc_report(resp)
    assert len(recs) == 2
    assert recs[0].code_bytes == bytes([0x01, 0x23, 0x45])
    assert recs[0].status == 0x01
    assert recs[1].status == 0x08


def test_nrc_name_known_and_unknown():
    assert uds.nrc_name(0x33) == "securityAccessDenied"
    assert "unbekannt" in uds.nrc_name(0x99)
