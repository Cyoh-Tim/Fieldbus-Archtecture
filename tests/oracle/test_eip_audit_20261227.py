"""EtherNet/IP 스택 — 2026-12-27 감사 (A20261227-2..6). 보고서 docs/reports/audits/20261227-eip-stack.md.

test_eip_oracle.py 의 사양 기반 인코더·픽스처를 그대로 쓴다. 기대값은 독립 구현 OpENer (fb90c99) 의 동작과
recv(2) 의미다. 스택 코드를 참조하지 않는다. 표시가 없는 파라미터는 대조군이다.
"""
import multiprocessing as mp
import os
import shutil
import socket
import struct
import subprocess
import threading
import time
import uuid

import pytest

from conftest import dut_path, free_port, known_defect
from test_eip_oracle import (  # noqa: F401  (픽스처 재노출)
    CFG_ASM, DEFAULT_FO_PATH, IN_ASM, IN_SIZE, OUT_ASM, OUT_SIZE,
    FbApiDut, Session, SessionFrom, _serial, adapter_dut, cip_with_items, encap, ext_status,
    fbapi_cfg, fo_ex, forward_open, get_output, io_socket, mr, o2t_packet, open_class1, reply_data,
    sess, sockaddr_item, wait_output,
)

NOP = encap(0x0000, b"")


# ------------------------------------------------------------------ A20261227-2 TCP 연결 하나가 poll 을 독점
def _nop_flood(port, seconds, src="127.0.0.2"):
    c = socket.create_connection(("127.0.0.1", port), timeout=2, source_address=(src, 0))
    c.settimeout(0.5)
    blob = NOP * 40000
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            c.sendall(blob)
        except OSError:
            break
    c.close()


def _t2o_gaps(u, t2o_id, seconds):
    """seconds 동안 받은 T→O 의 도착 시각으로 (개수, 가장 긴 간격 s) 를 잰다."""
    u.settimeout(0.05)
    t0 = last = time.monotonic()
    n, worst = 0, 0.0
    while time.monotonic() - t0 < seconds:
        try:
            pkt = u.recv(2048)
        except socket.timeout:
            continue
        if len(pkt) >= 20 and struct.unpack_from("<I", pkt, 6)[0] == t2o_id:
            now = time.monotonic()
            worst, last, n = max(worst, now - last), now, n + 1
    return n, max(worst, time.monotonic() - last)


@known_defect("A20261227-2", "TCP 연결 하나의 읽기에 상한이 없어, 계속 보내는 연결 하나가 eip_stack_poll 을 붙잡고 "
              "T→O 생산·워치독·앱 API 를 멈춘다 (세션 없이도 됨)")
def test_one_tcp_client_cannot_stall_class1_production(sess, eip_dut):
    """세션도 없는 TCP 연결 하나가 NOP 을 이어 보내도 다른 Originator 의 T→O (RPI 20 ms) 는 계속 나와야 한다."""
    u = io_socket()
    _, t2o_id, _ = open_class1(sess, items=[(0x8001, sockaddr_item("127.0.0.1", u.getsockname()[1]))], mult=7)
    n0, gap0 = _t2o_gaps(u, t2o_id, 1.0)
    assert n0 >= 30 and gap0 < 0.2, f"전제: 부하 없이 {n0}개, 최대 간격 {gap0:.3f}s"
    p = mp.get_context("fork").Process(target=_nop_flood, args=(eip_dut.port, 2.5), daemon=True)
    p.start()
    time.sleep(0.3)
    n, gap = _t2o_gaps(u, t2o_id, 2.0)
    p.join(5)
    u.close()
    print(f"\nidle: {n0}개/1 s gap {gap0*1000:.0f} ms, NOP 연결 1개: {n}개/2 s gap {gap*1000:.0f} ms")
    assert gap < 0.2, f"T→O 최대 간격 {gap*1000:.0f} ms ({n}개/2 s, 기대 약 80개)"


# ------------------------------------------------------------------ A20261227-3 길이 0 UDP 데이터그램
def _zero_len(port, rate, seconds):
    z = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    z.bind(("127.0.0.2", 0))
    end, step = time.monotonic() + seconds, 1.0 / rate
    nxt = time.monotonic()
    while time.monotonic() < end:
        z.sendto(b"", ("127.0.0.1", port))
        nxt += step
        time.sleep(max(0.0, nxt - time.monotonic()))
    z.close()


@pytest.mark.parametrize("payload_rate", [
    pytest.param(0, id="control"),
    pytest.param(400, id="zero_len_400pps", marks=known_defect(
        "A20261227-3", "길이 0 UDP 데이터그램을 '더 없음' 으로 보고 그 poll 의 수신을 끝내, 정상 O→T 가 뒤로 밀린다")),
])
def test_zero_length_datagrams_do_not_block_o2t(tmp_path, payload_rate):
    """다른 호스트가 UDP I/O 포트로 길이 0 데이터그램을 초당 400개 보내도 O→T 는 poll 한 번 안에 반영돼야 한다."""
    d = FbApiDut(fbapi_cfg(), tmp_path)  # 제품 경로: cycle_ms 8
    s, u = Session(d.port), io_socket()
    try:
        o2t_id, _, _ = open_class1(s, o2t_size=8 + 2, t2o_size=64 + 2, mult=7)
        if payload_rate:
            p = mp.get_context("fork").Process(target=_zero_len, args=(d.udp_port, payload_rate, 5), daemon=True)
            p.start()
            time.sleep(3)
        want = bytes([0x5A] * 8)
        t0 = time.monotonic()
        for i in range(1, 6):
            u.sendto(o2t_packet(o2t_id, i, want), ("127.0.0.1", d.udp_port))
            time.sleep(0.02)
        got = wait_output(s, want, timeout=0.5)
        dt = time.monotonic() - t0
        print(f"\nrate={payload_rate}: output={got.hex()} after {dt*1000:.0f} ms")
        assert got == want, f"O→T 5개를 보내고 {dt*1000:.0f} ms 뒤 출력 {got.hex()}"
    finally:
        u.close()
        s.close()
        d.close()


# ------------------------------------------------------------------ A20261227-4 다중 NIC 에서 멀티캐스트 T→O 인터페이스
def _ip(*args, ns=None):
    subprocess.run((["ip", "netns", "exec", ns] if ns else []) + ["ip", *args], check=True, capture_output=True)


@pytest.fixture
def two_nic():
    """DUT namespace 에 NIC 2개: up (기본 경로), fld (스캐너가 있는 필드버스 망)."""
    if os.geteuid() != 0 or not shutil.which("ip"):
        pytest.skip("root 와 ip 명령이 필요하다 (netns/veth)")
    tag = uuid.uuid4().hex[:5]
    ns, n = f"eip2n{tag}", int(tag[:2], 16)
    try:
        _ip("netns", "add", ns)
    except subprocess.CalledProcessError:
        pytest.skip("netns 를 만들 수 없다 (컨테이너 권한)")
    try:
        for name, net in (("u", 88), ("f", 89)):
            _ip("link", "add", f"v{name}{tag}", "type", "veth", "peer", "name", f"i{name}{tag}")
            _ip("link", "set", f"i{name}{tag}", "netns", ns)
            _ip("addr", "add", f"10.{net}.{n}.1/24", "dev", f"v{name}{tag}")
            _ip("link", "set", f"v{name}{tag}", "up")
            _ip("addr", "add", f"10.{net}.{n}.2/24", "dev", f"i{name}{tag}", ns=ns)
            _ip("link", "set", f"i{name}{tag}", "up", ns=ns)
        _ip("link", "set", "lo", "up", ns=ns)
        _ip("route", "add", "default", "via", f"10.88.{n}.1", ns=ns)
        yield ns, f"10.88.{n}.1", f"10.89.{n}.1", f"10.89.{n}.2"
    finally:
        for name in "uf":
            subprocess.run(["ip", "link", "del", f"v{name}{tag}"], capture_output=True)
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)


def _group_socket(group, ifaddr):
    m = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    m.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    m.setsockopt(socket.IPPROTO_IP, 49, 0)  # IP_MULTICAST_ALL=0: 가입한 인터페이스 것만
    m.bind((group, 2222))
    m.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(ifaddr))
    return m


def _count(m, seconds):
    m.settimeout(0.05)
    end, n, src = time.monotonic() + seconds, 0, None
    while time.monotonic() < end:
        try:
            _, src = m.recvfrom(2048)
            n += 1
        except socket.timeout:
            pass
    return n, src


@pytest.mark.parametrize("bind", [
    pytest.param("DUT", id="bind_nic-control"),
    pytest.param("0.0.0.0", id="bind_any", marks=known_defect(
        "A20261227-4", "bind_ip 가 비었거나 0.0.0.0 이면 멀티캐스트 T→O 가 Forward Open 이 들어온 NIC 가 아니라 "
        "기본 경로 NIC 로 나간다")),
])
def test_multicast_t2o_leaves_on_originator_interface(two_nic, bind):
    """멀티캐스트 T→O 는 Forward Open 이 들어온 NIC 로 나가야 한다 (기본 경로 NIC 가 아니라)."""
    ns, up_ip, fld_ip, dut_ip = two_nic
    dut = subprocess.Popen(["ip", "netns", "exec", ns, str(dut_path("eip_oracle_adapter")),
                            "--bind-ip", dut_ip if bind == "DUT" else bind,
                            "--tcp-port", "44818", "--udp-port", "2222"], stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.5)

        class S(Session):
            def __init__(self):
                self.sock = socket.create_connection((dut_ip, 44818), timeout=2)
                self.sock.sendall(encap(0x0065, struct.pack("<HH", 1, 0)))
                self.handle = struct.unpack_from("<I", self._recv(), 4)[0]

        s = S()
        s.sock.sendall(encap(0x006F, struct.pack("<IHH", 0, 0, 2) + struct.pack("<HH", 0, 0)
                             + _b2(forward_open(OUT_SIZE + 2, IN_SIZE + 2, next(_serial), t2o_p2p=False)), s.handle))
        pkt = s._recv()
        off, group = 24 + 8, None
        while off < len(pkt):
            typ, ln = struct.unpack_from("<HH", pkt, off)
            if typ == 0x8001:
                group = socket.inet_ntoa(pkt[off + 8:off + 12])
            off += 4 + ln
        assert group, f"멀티캐스트 FO 실패: {pkt.hex()}"
        fld, up = _group_socket(group, fld_ip), _group_socket(group, up_ip)
        nf, _ = _count(fld, 1.0)
        nu, src = _count(up, 0.5)
        s.close()
        print(f"\nbind={bind} group={group}: 필드버스 NIC {nf}개/1 s, 기본 경로 NIC {nu}개/0.5 s (src {src})")
        assert nf >= 20, f"스캐너 쪽 NIC 에서 T→O {nf}개, 기본 경로 NIC 로 {nu}개 (src {src})"
    finally:
        dut.terminate()
        dut.wait(5)


def _b2(cip):
    return struct.pack("<HH", 0x00B2, len(cip)) + cip


# ------------------------------------------------------------------ A20261227-5 소유권 없는 연결이 구성 데이터를 바꿈
INPUT_ONLY_PATH = bytes([0x20, 0x04, 0x24, CFG_ASM, 0x2C, 152, 0x2C, IN_ASM])


def _cfg_seg(b: bytes) -> bytes:
    return bytes([0x80, len(b) // 2]) + b


@pytest.mark.parametrize("second,ok", [
    pytest.param(b"\xAA\xBB", True, id="same_config-control"),
    pytest.param(b"\x11\x22", False, id="different_config", marks=known_defect(
        "A20261227-5", "소유권 없는 Input Only 연결의 구성 데이터가 열려 있는 Exclusive Owner 의 구성을 덮어쓴다 "
        "(0x01/0x0106 이어야)")),
])
def test_input_only_cannot_replace_config_of_open_owner(adapter_dut, second, ok):
    """Exclusive Owner 가 구성 AA BB 로 열려 있는 동안, 다른 Originator 의 Input Only 가 다른 구성 데이터를 실으면
    0x01/0x0106 이고 구성 Assembly 는 그대로여야 한다. 같은 데이터면 수락 (OpENer HandleConfigData)."""
    d = adapter_dut("--config-size", "2")
    a, b = Session(d.port), SessionFrom(d.port, "127.0.0.2")
    try:
        open_class1(a, path=DEFAULT_FO_PATH + _cfg_seg(b"\xAA\xBB"), mult=7)
        assert reply_data(a.cip(mr(0x0E, 0x04, CFG_ASM, 3))) == b"\xAA\xBB", "전제"
        rsp = b.cip(fo_ex(next(_serial), o2t_size=2, path=INPUT_ONLY_PATH + _cfg_seg(second), mult=7))
        cfg = reply_data(a.cip(mr(0x0E, 0x04, CFG_ASM, 3)))
        print(f"\nInput Only + {second.hex()} -> {rsp.hex()}, config now {cfg.hex()}")
        if ok:
            assert rsp[2] == 0x00, rsp.hex()
        else:
            assert cfg == b"\xAA\xBB", f"열려 있는 Exclusive Owner 의 구성이 {cfg.hex()} 로 바뀜 (응답 {rsp.hex()})"
            assert (rsp[2], ext_status(rsp)) == (0x01, 0x0106), rsp.hex()
    finally:
        a.close()
        b.close()


# ------------------------------------------------------------------ A20261227-6 TLS 포트가 bind_ip 를 무시
def _can_connect(ip, port):
    try:
        socket.create_connection((ip, port), timeout=1).close()
        return True
    except OSError:
        return False


@known_defect("A20261227-6", "TLS 포트가 bind_ip 를 무시하고 모든 인터페이스에서 듣는다")
def test_tls_port_listens_on_bind_ip_only(tmp_path):
    tls = free_port()
    d = FbApiDut(fbapi_cfg({"bind_ip": "127.0.0.2", "security_class": 2, "psk_hex": "11" * 32,
                            "secure_tcp_port": tls}), tmp_path)
    try:
        seen = {(n, ip): _can_connect(ip, p) for n, p in (("tcp", d.port), ("tls", tls))
                for ip in ("127.0.0.2", "127.0.0.1")}
        print(f"\n{seen}")
        assert seen[("tcp", "127.0.0.2")] and not seen[("tcp", "127.0.0.1")], seen
        assert seen[("tls", "127.0.0.2")], seen
        assert not seen[("tls", "127.0.0.1")], f"bind_ip 127.0.0.2 인데 TLS 포트가 127.0.0.1 에서도 열림: {seen}"
    finally:
        d.close()
