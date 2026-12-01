from ocean_open_tools import isotp


def test_single_frame_roundtrip():
    payload = b"\x22\xef\xf7"
    frames = isotp.build_frames(payload)
    assert len(frames) == 1
    assert frames[0][0] == len(payload)

    reasm = isotp.Reassembler()
    done, msg = reasm.feed(frames[0])
    assert done and msg == payload


def test_multiframe_matches_doc_example():
    # 27 02 + 64 Byte Key = 66 Byte -> FF "10 42" + 6B, dann 9 CF (21..29),
    # insgesamt 10 Frames a 8 Byte.
    payload = bytes([0x27, 0x02]) + bytes(range(64))
    assert len(payload) == 66
    frames = isotp.build_frames(payload)
    assert len(frames) == 10
    assert frames[0][:2] == bytes([0x10, 0x42])
    for i, f in enumerate(frames[1:], start=1):
        assert f[0] == 0x20 | (i & 0x0F)


def test_multiframe_roundtrip():
    payload = bytes(range(66))
    frames = isotp.build_frames(payload)
    reasm = isotp.Reassembler()
    result = None
    for f in frames:
        done, msg = reasm.feed(f)
        if done:
            result = msg
    assert result == payload


def test_flow_control_microseconds_below_0x80():
    fc = isotp.parse_flow_control(bytes([0x30, 0x08, 0x05]))
    assert fc.block_size == 8
    assert fc.stmin_us == 5


def test_flow_control_f1_f9_scale():
    fc = isotp.parse_flow_control(bytes([0x30, 0x00, 0xF2]))
    assert fc.stmin_us == 200


def test_effective_separation_floor():
    assert isotp.effective_separation_ns(1) == isotp.MIN_SEPARATION_NS
