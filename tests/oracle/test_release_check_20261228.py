"""릴리스 전 풀 점검 (2026-12-28, A20261228-1..5). 보고서 docs/reports/audits/20261228-release-check.md.

부하·지연 시험은 상대(가짜 PLC, 폭주 연결, 정상 클라이언트)를 모두 **별도 프로세스**로 띄운다. 같은 프로세스의 스레드로 두면
GIL 때문에 하네스 지연이 DUT 지연으로 보인다. 프로토콜 바이트는 사양 기반으로 직접 만든다 (저장소 스택 코드 미사용).
"""
import json
import multiprocessing
import os
import select
import shutil
import socket
import struct
import subprocess
import time
import uuid

import pytest
from scapy.all import Ether, raw
from scapy.contrib.pnio import ProfinetIO
from scapy.contrib.pnio_rpc import IODControlReq
from scapy.layers.dcerpc import DceRpc4

import test_pn_oracle as pn
from conftest import dut_path, free_port, known_defect, wait_tcp

mp = multiprocessing.get_context("fork")


# ---------------------------------------------------------------- 공통: 앱 DUT, 가짜 PLC
class App:
    """mb_slmp_oracle_app (공개 fb_api 만 쓰는 앱) 줄 프로토콜."""

    def __init__(self, cfg, path):
        path.write_text(json.dumps(cfg))
        self.proc = subprocess.Popen([str(dut_path("mb_slmp_oracle_app")), str(path)], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self.open_rc = int(self.proc.stdout.readline().split()[1])

    def cmd(self, line, timeout=5.0):
        """한 줄 명령. timeout 안에 답이 없으면 None (그 뒤로는 이 앱에 명령을 보내지 않는다)."""
        self.proc.stdin.write(line + "\n")
        if not select.select([self.proc.stdout], [], [], timeout)[0]:
            return None
        return self.proc.stdout.readline().split()

    def close(self):
        self.proc.kill()
        self.proc.wait()
        self.proc.stdin.close()
        self.proc.stdout.close()


@pytest.fixture
def app(tmp_path):
    apps = []

    def start(cfg):
        a = App(cfg, tmp_path / f"app{len(apps)}.json")
        apps.append(a)
        return a

    yield start
    for a in apps:
        a.close()


def _recvn(c, n):
    buf = b""
    while len(buf) < n:
        chunk = c.recv(n - len(buf))
        if not chunk:
            raise ConnectionError
        buf += chunk
    return buf


def _plc_main(port, exc, delay_s, value, addrs):
    """가짜 Modbus PLC (FC03/06/16). exc 가 있으면 모든 요청에 그 예외로 답한다. 받은 PDU 주소를 addrs 에 남긴다."""
    srv = socket.create_server(("127.0.0.1", port))
    while True:
        c, _ = srv.accept()
        try:
            while True:
                tid, _pid, length, unit = struct.unpack(">HHHB", _recvn(c, 7))
                pdu = _recvn(c, length - 1)
                addr, qty = struct.unpack_from(">HH", pdu, 1)
                addrs.append(addr)
                time.sleep(delay_s)
                if exc:
                    rsp = bytes([pdu[0] | 0x80, exc])
                elif pdu[0] == 3:
                    rsp = bytes([3, 2 * qty]) + struct.pack(">H", value) * qty
                else:
                    rsp = pdu[:5]
                c.sendall(struct.pack(">HHHB", tid, 0, len(rsp) + 1, unit) + rsp)
        except (ConnectionError, OSError):
            c.close()


@pytest.fixture
def plc():
    mgr = multiprocessing.Manager()
    procs = []

    def start(exc=0, delay_s=0.0, value=100):
        port, addrs = free_port(), mgr.list()
        p = mp.Process(target=_plc_main, args=(port, exc, delay_s, value, addrs), daemon=True)
        p.start()
        procs.append(p)
        wait_tcp(port)
        p.port, p.addrs = port, addrs
        return p

    yield start
    for p in procs:
        p.kill()
        p.join()
    mgr.shutdown()


def mb_cfg(role, port, points, **params):
    return {"protocol": "modbus_tcp", "device": {"name": "rel", "role": role}, "cycle_ms": 8,
            "protocol_params": {"role": role, "ip": "127.0.0.1", "port": port, "timeout_ms": 500, **params},
            "points": points}


def holding(name, access, start, **addr):
    return {"name": name, "access": access, "data_type": "uint16",
            "address": {"modbus": {"type": "holding", "start": start, **addr}}}


# ---------------------------------------------------------------- A20261228-2 Modbus 시작 주소 절단
# 440001 은 6자리 참조 번호로 PDU 40000 이다 (docs/protocols/modbus.md 4.2). PDU 주소는 0..65535 (V1.1b3 4.4) 라
# 그 밖의 값은 fb_open 이 거부하거나, 적어도 다른 주소로 요청을 보내면 안 된다.
@pytest.mark.parametrize("start,addr,allowed", [
    pytest.param(40101, {}, {100}, id="40101-control"),
    pytest.param(440001, {}, {40000}, id="440001",
                 marks=known_defect("A20261228-2", "Modbus 시작 주소를 16비트로 잘라 다른 레지스터를 읽고 쓴다 (440001 -> 6784)")),
    pytest.param(65636, {"zero_based": True}, set(), id="zero_based-65636",
                 marks=known_defect("A20261228-2", "범위 밖 PDU 주소 65636 을 100 으로 잘라 읽고 쓴다")),
    pytest.param(-5, {"zero_based": True}, set(), id="zero_based-negative",
                 marks=known_defect("A20261228-2", "음수 시작 주소를 0 으로 바꿔 읽고 쓴다")),
])
def test_modbus_client_never_uses_truncated_address(app, plc, start, addr, allowed):
    p = plc()
    a = app(mb_cfg("client", p.port, [holding("v", "readwrite", start, **addr)]))
    if a.open_rc == 0:
        a.cmd("START")
        a.cmd("WU32 v 4660")
        time.sleep(0.3)
    seen = set(p.addrs)
    assert seen <= allowed, f"start={start}: PLC 가 받은 PDU 주소 {sorted(seen)}, 허용 {sorted(allowed)}"
    if start == 40101:
        assert seen == allowed, f"대조군: {seen}"


# ---------------------------------------------------------------- A20261228-3 통신 실패인데 읽기가 FB_OK
# docs/app_api.md: FB_ERR_IO = "어댑터 connect/read/write I/O". 같은 조건의 SLMP 클라이언트는 FB_ERR_IO 를 돌려준다.
@pytest.mark.parametrize("fault", [
    pytest.param("none", id="healthy-control"),
    pytest.param("exception", marks=known_defect(
        "A20261228-3", "PLC 가 예외로만 답하는데 fb_read 가 한 번도 읽은 적 없는 값 0 을 FB_OK 로 돌려준다")),
    pytest.param("killed", marks=known_defect(
        "A20261228-3", "PLC 가 꺼진 뒤에도 fb_read 가 옛 값을 FB_OK 로 돌려준다")),
])
def test_modbus_client_read_reports_comm_failure(app, plc, fault):
    p = plc(exc=2 if fault == "exception" else 0)
    a = app(mb_cfg("client", p.port, [holding("v", "write", 40101)]))
    assert a.open_rc == 0
    a.cmd("START")
    time.sleep(0.5)
    if fault != "exception":
        assert a.cmd("RU32 v") == ["R", "0", "100"], "전제: 정상 PLC 의 값을 읽는다"
    if fault == "killed":
        p.kill()
        p.join()
        time.sleep(1.5)
    r = a.cmd("RU32 v")
    if fault == "none":
        assert r == ["R", "0", "100"], r
    else:
        assert int(r[1]) != 0, f"{fault}: fb_read_u32 가 {r} (rc 0 = FB_OK)"


# ---------------------------------------------------------------- A20261228-4 서버: 연결 하나가 다른 클라이언트를 굶김
MB_REQ = bytes.fromhex("000100000006010300640001")
SLMP_REQ = bytes.fromhex("500000ffff03000c00100001040000640000a80100")


def _flood_main(port, frame, seconds):
    c = socket.create_connection(("127.0.0.1", port), source_address=("127.0.0.2", 0))
    c.setblocking(False)
    blob, off, end = frame * 3000, 0, time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            off = (off + c.send(blob[off:])) % len(blob)
        except BlockingIOError:
            pass
        except OSError:
            return
        try:
            while c.recv(1 << 20):
                pass
        except BlockingIOError:
            pass
        except OSError:
            return


def _worst_latency_ms(port, frame, seconds):
    """127.0.0.3 의 정상 클라이언트가 10 ms 마다 요청할 때 가장 긴 응답 시간. 연결이 끊기거나 1.5 s 를 넘으면 그 값."""
    c = socket.create_connection(("127.0.0.1", port), source_address=("127.0.0.3", 0))
    c.settimeout(1.5)
    worst, end = 0.0, time.monotonic() + seconds
    while time.monotonic() < end:
        t = time.monotonic()
        try:
            c.sendall(frame)
            if not c.recv(4096):
                return 9999.0
        except socket.timeout:
            return 1500.0
        except OSError:
            return 9999.0
        worst = max(worst, (time.monotonic() - t) * 1000)
        time.sleep(0.01)
    c.close()
    return worst


@known_defect("A20261228-4", "서버가 한 연결의 recv 를 EAGAIN 까지 상한 없이 처리해, 계속 보내는 연결 하나가 "
              "다른 클라이언트와 앱 API 를 멈춘다")
@pytest.mark.parametrize("proto", ["modbus", "slmp"])
def test_one_client_cannot_starve_others(app, proto):
    port = free_port()
    if proto == "modbus":
        cfg, frame = mb_cfg("server", port, [holding("v", "readwrite", 40101)]), MB_REQ
    else:
        cfg = {"protocol": "slmp", "device": {"name": "rel", "role": "server"}, "cycle_ms": 8,
               "protocol_params": {"role": "server", "ip": "127.0.0.1", "port": port, "frame": "3E"},
               "points": [{"name": "v", "access": "readwrite", "data_type": "uint16",
                           "address": {"slmp": {"device": "D", "address": "100", "quantity": 1}}}]}
        frame = SLMP_REQ
    a = app(cfg)
    assert a.open_rc == 0
    a.cmd("START")
    wait_tcp(port)
    idle = _worst_latency_ms(port, frame, 0.5)
    assert idle < 100, f"전제: 부하 없이 최대 {idle:.1f} ms"
    p = mp.Process(target=_flood_main, args=(port, frame, 4.0), daemon=True)
    p.start()
    time.sleep(0.3)
    worst = _worst_latency_ms(port, frame, 3.0)
    p.join(6)
    print(f"\n{proto}: 평소 최대 {idle:.1f} ms, 연결 하나 폭주 중 최대 {worst:.0f} ms")
    assert worst < 200, f"{proto}: 다른 클라이언트 최대 응답 {worst:.0f} ms (평소 {idle:.1f} ms)"


# ---------------------------------------------------------------- A20261228-5 앱 API 가 사이클 스레드에 굶음
# docs/app_api.md: 앱 읽기/쓰기는 사이클과 동시에 부를 수 있다. 앱은 길어야 진행 중인 poll 하나를 기다리면 된다.
@known_defect("A20261228-5", "사이클 스레드가 런타임 잠금을 놓자마자 다시 잡아, 앱의 fb_read 가 여러 poll 동안 들어가지 못한다")
def test_app_read_waits_at_most_about_one_poll(app, plc):
    n, delay = 10, 0.005
    p = plc(delay_s=delay)
    a = app(mb_cfg("client", p.port, [holding(f"p{i}", "write", 40101 + 10 * i) for i in range(n)]))
    assert a.open_rc == 0
    a.cmd("START")
    time.sleep(0.3)
    t, end = [], time.monotonic() + 5
    while time.monotonic() < end:
        t0 = time.monotonic()
        done = a.cmd("RU32 p0", timeout=2.0)
        t.append((time.monotonic() - t0) * 1000)
        if done is None:
            break
        time.sleep(0.003)
    poll_ms = n * delay * 1000
    print(f"\npoll 약 {poll_ms:.0f} ms, fb_read 평균 {sum(t)/len(t):.0f} ms, 최대 {max(t):.0f} ms, {len(t)}회")
    assert max(t) < 3 * poll_ms, f"fb_read 최대 {max(t):.0f} ms (poll 하나 약 {poll_ms:.0f} ms)"


# ---------------------------------------------------------------- A20261228-1 PN: 무관한 프레임이 O→T 를 밀어냄
def _pps_main(iface, frame, pps, seconds):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    t0, sent = time.monotonic(), 0
    while (now := time.monotonic()) - t0 < seconds:
        while sent < (now - t0) * pps:
            try:
                s.send(frame)
            except OSError:
                pass
            sent += 1
        time.sleep(0.0005)


def _o2t_main(iface, hdr):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    cc, nxt = 0, time.monotonic()
    while True:
        s.send(hdr + struct.pack(">HBB", cc & 0xFFFF, 0x35, 0))
        cc += 512
        nxt += 0.016
        time.sleep(max(0.0, nxt - time.monotonic()))


@pytest.fixture
def pn_net():
    if os.geteuid() != 0 or not shutil.which("ip"):
        pytest.skip("root 와 ip 명령이 필요하다 (netns/veth, AF_PACKET)")
    tag = uuid.uuid4().hex[:6]
    ns, outer, inner, n = f"pnrel{tag}", f"vr{tag}a", f"vr{tag}b", int(tag[:2], 16)
    sh = lambda *a: subprocess.run(a, check=True, capture_output=True, text=True).stdout  # noqa: E731
    try:
        sh("ip", "netns", "add", ns)
    except subprocess.CalledProcessError:
        pytest.skip("netns 를 만들 수 없다 (컨테이너 권한)")
    try:
        sh("ip", "link", "add", outer, "type", "veth", "peer", "name", inner)
        sh("ip", "link", "set", inner, "netns", ns)
        sh("ip", "link", "set", "dev", outer, "address", pn.CONTROLLER_MAC)
        sh("ip", "addr", "add", f"10.77.{n}.1/24", "dev", outer)
        sh("ip", "link", "set", outer, "up")
        sh("ip", "netns", "exec", ns, "ip", "addr", "add", f"10.77.{n}.2/24", "dev", inner)
        sh("ip", "netns", "exec", ns, "ip", "link", "set", inner, "up")
        mac = sh("ip", "netns", "exec", ns, "cat", f"/sys/class/net/{inner}/address").strip()
        yield ns, outer, inner, f"10.77.{n}.1", f"10.77.{n}.2", mac
    finally:
        subprocess.run(["ip", "link", "del", outer], capture_output=True)
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)


@pytest.mark.parametrize("pps", [
    pytest.param(500, id="500pps-control"),
    pytest.param(20000, id="20000pps", marks=known_defect(
        "A20261228-1", "모든 EtherType 을 받는 소켓에서 poll 당 16 프레임만 꺼내, PROFINET 과 무관한 프레임이 많으면 O→T 가 "
        "밀려 data-hold 로 AR 이 끊긴다")),
])
def test_unrelated_traffic_does_not_drop_ar(pn_net, pps):
    """컨트롤러가 O→T 를 제때 보내는 동안, 다른 스테이션의 브로드캐스트(ARP) 가 많아도 AR 은 유지돼야 한다."""
    ns, outer, inner, ctl_ip, dev_ip, mac = pn_net
    dut = subprocess.Popen(["ip", "netns", "exec", ns, str(dut_path("pn_oracle_lab")), inner, dev_ip, "20", "8000"],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    procs = []
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        assert dut.stdout.readline().strip() == "READY"
        u.bind((ctl_ip, 34964))
        u.settimeout(2.0)
        u.sendto(raw(pn.connect_pdu(scf=32, rr=16, hold=10)), (dev_ip, 34964))  # data-hold 160 ms
        status, _ = pn.ndr_response(DceRpc4(u.recvfrom(4096)[0]))
        assert status == 0, f"Connect {status:08x}"
        hdr = raw(Ether(dst=mac, src=pn.CONTROLLER_MAC, type=0x8892) / ProfinetIO(frameID=0x8000)) + bytes(pn.C_SDU_LEN)
        procs.append(mp.Process(target=_o2t_main, args=(outer, hdr), daemon=True))
        procs[-1].start()
        time.sleep(0.05)
        u.sendto(raw(pn.pnio_request(4, [IODControlReq(ARUUID=pn.AR_UUID, SessionKey=pn.SESSION_KEY,
                                                       ControlCommand_PrmEnd=1)], seqnum=20)), (dev_ip, 34964))
        time.sleep(0.5)
        arp = raw(Ether(dst="ff:ff:ff:ff:ff:ff", src="02:66:66:66:66:66", type=0x0806)) + bytes(46)
        procs.append(mp.Process(target=_pps_main, args=(outer, arp, pps, 3.0), daemon=True))
        procs[-1].start()
        time.sleep(2.0)
        k = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x8892))
        k.bind((outer, 0x8892))
        k.settimeout(0.1)
        want, got, end = bytes.fromhex(mac.replace(":", "")), 0, time.monotonic() + 0.8
        while time.monotonic() < end:
            try:
                f = k.recv(2048)
            except socket.timeout:
                continue
            got += f[6:12] == want and 0x8000 <= struct.unpack_from(">H", f, 14)[0] <= 0xBFFF
        k.close()
        print(f"\n무관한 프레임 {pps}/s: 장치 RTC1 {got}개/0.8 s (정상 약 50)")
        assert got >= 25, f"무관한 프레임 {pps}/s 에서 장치 RTC1 {got}개/0.8 s — AR 끊김"
    finally:
        for p in procs:
            p.kill()
            p.join()
        u.close()
        dut.terminate()
        dut.wait(5)
        dut.stdout.close()
