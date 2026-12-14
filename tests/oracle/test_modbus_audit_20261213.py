"""Modbus — 오라클: pymodbus 3.15.0 + Modbus Application Protocol V1.1b3. 2026-12-13 감사 (A20261213-1..5).

보고서: docs/reports/audits/20261213-modbus.md. test_modbus_oracle.py 의 헬퍼(가짜 서버, DUT 하네스)를 그대로 쓴다.
기대값은 pymodbus 동작과 사양서 절이다. 스택 코드를 참조하지 않는다.
"""
import os
import socket
import struct
import threading
import time

import pytest
from pymodbus.client import ModbusTcpClient

from conftest import known_defect

from test_modbus_oracle import (  # noqa: F401  (픽스처 재노출)
    UNIT, FakeMbServer, ScriptedMbServer, _mbap, _regs_pdu, holding_point,
    mb_app_factory, mb_client_dut,
)


def _cpu_s(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")


@known_defect("A20261213-1", "응답을 읽지 않는 마스터 하나로 서버 이벤트 루프가 CPU 를 다 쓴다 (#269 뒤 wait_fds 가 tx 꼬리가 남아도 POLLIN 을 기다린다). "
              "사양 구동 모델: 요청이 없으면 잠든다")
# F1 ------------------------------------------------------------------
def test_f1_server_idle_cpu_while_master_stalls(mb_app_factory):
    app = mb_app_factory([holding_point("v", 0)], cycle_ms=1000)
    pid = app.proc.pid
    c0 = _cpu_s(pid); time.sleep(1.0); idle = _cpu_s(pid) - c0
    n = 60000
    blob = b"".join(struct.pack(">HHHBBHH", i & 0xFFFF, 0, 6, UNIT, 3, 0, 125) for i in range(n))
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.connect(("127.0.0.1", app.port))
    threading.Thread(target=lambda: s.sendall(blob), daemon=True).start()
    time.sleep(1.0)
    c1 = _cpu_s(pid); t1 = time.monotonic()
    time.sleep(3.0)
    c2 = _cpu_s(pid); t2 = time.monotonic()
    # 다른 마스터는 여전히 응답을 받는가
    c = ModbusTcpClient("127.0.0.1", port=app.port, timeout=2, retries=0)
    assert c.connect()
    rr = c.read_holding_registers(0, count=1, device_id=UNIT)
    c.close()
    s.close()
    ratio = (c2 - c1) / (t2 - t1)
    print(f"\nF1 idle_cpu_1s={idle:.2f}s stalled_cpu_ratio={ratio:.2f} other_master_ok={not rr.isError()}")
    assert ratio < 0.2, f"멈춘 마스터 하나로 DUT CPU {ratio:.0%}"


@known_defect("A20261213-2", "클라이언트가 PDU 주소 10000 이상을 읽지도 쓰지도 못한다 (미러 범위 MB_MAP_REGS_MAX). "
              "사양 §4.4 주소 0..65535, pymodbus 는 40000 을 읽고 쓴다")
# F2 ------------------------------------------------------------------
def test_f2_client_address_above_10000(mb_app_factory):
    srv = FakeMbServer()
    try:
        app = mb_app_factory([holding_point("sun", 40000)], role="client", port=srv.port,
                             timeout_ms=300)
        poll = app.cmd("POLL", timeout=15)
        r = app.cmd("RU32 sun")
        w = app.cmd("WU32 sun 0x1234")
        c = ModbusTcpClient("127.0.0.1", port=srv.port, timeout=2, retries=0)
        assert c.connect()
        rr = c.read_holding_registers(40000, count=1, device_id=UNIT)
        wr = c.write_register(40000, 0x1234, device_id=UNIT)
        c.close()
    finally:
        srv.close()
    print(f"\nF2 DUT POLL={poll} RU32={r} WU32={w} requests={srv.requests}")
    print(f"F2 pymodbus read={rr.registers if not rr.isError() else rr} write_err={wr.isError()}")
    assert r == ["R", "0", str((0xC000 + 40000) & 0xFFFF)], r
    assert w == ["W", "0"], w


# F3 ------------------------------------------------------------------
class DribbleServer(ScriptedMbServer):
    """정상 응답을 1바이트씩 gap 초 간격으로 보낸다."""

    def __init__(self, gap):
        self.gap = gap
        super().__init__(lambda tid, unit, pdu: None)

    def _serve(self, conn):
        from test_modbus_oracle import _recv_exact
        with conn:
            while True:
                try:
                    tid, _, length, unit = struct.unpack(">HHHB", _recv_exact(conn, 7))
                    pdu = _recv_exact(conn, length - 1)
                except (EOFError, OSError):
                    return
                self.requests.append((tid, unit, pdu))
                a, q = struct.unpack_from(">HH", pdu, 1)
                adu = _mbap(tid, unit, _regs_pdu(pdu[0], a, q))
                try:
                    for b in adu:
                        conn.sendall(bytes([b]))
                        time.sleep(self.gap)
                except OSError:
                    return


@known_defect("A20261213-3", "클라이언트 응답 대기가 recv 조각마다 client_timeout_ms 로 다시 걸려, 1바이트씩 흘리는 서버에 몇 초씩 묶인다. "
              "pymodbus 는 트랜잭션 전체 deadline")
def test_f3_client_response_wait_is_per_chunk(mb_client_dut):
    srv = DribbleServer(0.25)
    try:
        assert mb_client_dut.cmd(f"NEW {srv.port} 300") == ["NEW", "0"]
        assert mb_client_dut.cmd("START 0")[2] == "0"
        rsp = mb_client_dut.cmd("READ 0 h 5 1", timeout=30)
        c = ModbusTcpClient("127.0.0.1", port=srv.port, timeout=0.3, retries=0)
        assert c.connect()
        t0 = time.monotonic()
        try:
            rr = c.read_holding_registers(5, count=1, device_id=UNIT)
            pres = rr
        except Exception as e:  # noqa: BLE001
            pres = repr(e)
        pdt = time.monotonic() - t0
        c.close()
    finally:
        srv.close()
    print(f"\nF3 DUT={rsp}  pymodbus={pres} in {pdt*1000:.0f} ms")
    assert int(rsp[2]) < 0 and float(rsp[3]) < 1000, rsp


# F4 ------------------------------------------------------------------
@known_defect("A20261213-4", "protocol_params.unit_id 0 을 1 로 바꿔 보낸다. pymodbus device_id=0 은 Unit 0 으로 나간다")
def test_f4_client_unit_id_zero_sent_as_zero(mb_app_factory):
    srv = ScriptedMbServer(lambda tid, u, pdu: _mbap(tid, u, _regs_pdu(0x03, 5, 1)))
    try:
        app = mb_app_factory([holding_point("p", 5)], role="client", port=srv.port,
                             timeout_ms=300, unit_id=0)
        app.cmd("POLL", timeout=15)
    finally:
        srv.close()
    assert [u for _, u, _ in srv.requests][:1] == [0], [u for _, u, _ in srv.requests]


@known_defect("A20261213-4", "protocol_params.unit_id 256 을 거절하지 않고 (uint8_t) 로 잘라 Unit 0 으로 보낸다. 0..255 밖은 fb_open 실패여야 한다")
def test_f4_client_unit_id_out_of_range_rejected(mb_app_factory):
    srv = ScriptedMbServer(lambda tid, u, pdu: _mbap(tid, u, _regs_pdu(0x03, 5, 1)))
    try:
        with pytest.raises(RuntimeError):
            app = mb_app_factory([holding_point("p", 5)], role="client", port=srv.port,
                                 timeout_ms=300, unit_id=256)
            app.cmd("POLL", timeout=15)
    finally:
        srv.close()
    assert [u for _, u, _ in srv.requests] == [], [u for _, u, _ in srv.requests]


@known_defect("A20261213-5", "FC 1바이트뿐인 쓰기 응답 (FC05/06/15/16) 을 성공으로 받는다. "
              "사양 §6.5/6.6/6.11/6.12 응답은 5바이트, pymodbus 는 디코드 실패")
# F5 ------------------------------------------------------------------
@pytest.mark.parametrize("cmd", ["WREGS 0 5 1234", "WREGS 0 5 1 2", "WBITS 0 5 1", "WBITS 0 5 1 0 1"])
def test_f5_client_truncated_write_response(mb_client_dut, cmd):
    srv = ScriptedMbServer(lambda tid, unit, pdu: _mbap(tid, unit, pdu[:1]))
    try:
        assert mb_client_dut.cmd(f"NEW {srv.port} 300") == ["NEW", "0"]
        assert mb_client_dut.cmd("START 0")[2] == "0"
        rsp = mb_client_dut.cmd(cmd)
        c = ModbusTcpClient("127.0.0.1", port=srv.port, timeout=0.5, retries=0)
        assert c.connect()
        try:
            r = c.write_register(5, 0x1234, device_id=UNIT) if cmd == "WREGS 0 5 1234" else None
            pres = r
        except Exception as e:  # noqa: BLE001
            pres = repr(e)
        c.close()
    finally:
        srv.close()
    print(f"\nF5 {cmd}: DUT={rsp} pymodbus={pres} requests={[p.hex() for _, _, p in srv.requests]}")
    assert int(rsp[2]) < 0, f"FC 만 있는 쓰기 응답을 성공으로 받음: {rsp}"
