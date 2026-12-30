"""PROFINET 어댑터의 포인트 길이 기본값 (A20261230-1). 보고서 docs/reports/audits/20261230-pn-point-length.md.

EIP 어댑터의 A20261025-4 (#343) 와 같은 결함이다. PROFINET 데이터는 빅 엔디안이고 (IEC 61158 기본 타입, GSDML DataType),
크기는 data_type 이 정한다. 코어와 다른 어댑터의 data_type 기본값은 uint16 이다.
"""
import struct

import pytest

from conftest import known_defect
from test_pn_oracle import (  # noqa: F401  (픽스처 재노출)
    A1115_HOLD, APP_BASE_PARAMS, T2_LAYOUT, a1115_connect, a1115_oto, c_sdu, pn_app, rtc1_frames,
)

WHY = "length 를 생략한 숫자 포인트를 1바이트로 다뤄, 앞 바이트만 나가고 (300 -> 01 00, 5 -> 00 00) 앞 바이트만 읽는다"


def _point(access, dtype=None, length=None, **kw):
    p = {"name": "v", "access": access, "address": {"profinet": {"slot": 1, "subslot": 1, "byte_offset": 0}}, **kw}
    if dtype:
        p["data_type"] = dtype
    if length:
        p["length"] = length
    return p


def _open(pn_app, point):
    app = pn_app(dict(APP_BASE_PARAMS, security_class=0), [point])
    assert app.opened(), f"fb_open 실패: {app.startup}"
    return app


@pytest.mark.parametrize("dtype,length,value,wire", [
    pytest.param("uint16", 2, 300, struct.pack(">H", 300), id="uint16-length2-control"),
    pytest.param("uint8", None, 200, struct.pack(">B", 200), id="uint8-control"),
    pytest.param("uint16", None, 300, struct.pack(">H", 300), id="uint16-no_length", marks=known_defect("A20261230-1", WHY)),
    pytest.param("uint32", None, 70000, struct.pack(">I", 70000), id="uint32-no_length", marks=known_defect("A20261230-1", WHY)),
    pytest.param(None, None, 5, struct.pack(">H", 5), id="no_type-no_length", marks=known_defect("A20261230-1", WHY)),
])
def test_numeric_point_size_on_wire(pn_app, dtype, length, value, wire):
    """앱이 쓴 숫자가 장치 → 컨트롤러 RTC1 의 IO 데이터에 data_type 크기 그대로 나가야 한다."""
    app = _open(pn_app, _point("read", dtype, length))
    errs = [x for tag, x in app.cmd(f"WU32 v {value}") if tag == "ERR"]
    assert not errs, f"fb_write_u32 실패 {errs}"
    frames = rtc1_frames(app, poll_ms=60, layout=T2_LAYOUT)
    assert frames, "AR 수립 후 RTC1 프레임 없음"
    got = c_sdu(frames[-1])[:len(wire)]
    assert got == wire, f"{value}: 선로 {got.hex()} (기대 {wire.hex()})"


@pytest.mark.parametrize("length", [
    pytest.param(2, id="length2-control"),
    pytest.param(None, id="no_length", marks=known_defect("A20261230-1", WHY)),
])
def test_numeric_point_size_read_from_controller(pn_app, length):
    """컨트롤러가 쓴 UINT 300 을 앱이 300 으로 읽어야 한다."""
    app = _open(pn_app, _point("write", "uint16", length))
    _, mac = a1115_connect(app, hold=A1115_HOLD)
    app.eth(a1115_oto(mac, 0x0100, struct.pack(">H", 300)))
    vals = [x for tag, x in app.cmd("RF32 v") if tag == "F32"]
    assert vals, "fb_read_f32 실패"
    got = struct.unpack(">f", vals[0])[0]
    assert got == 300.0, f"컨트롤러가 쓴 300 을 앱이 {got} 으로 읽음"
