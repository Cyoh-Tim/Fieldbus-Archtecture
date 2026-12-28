"""EtherNet/IP TLS 경로 (자체 보안 프로파일 security_class 2) 오라클.

파이썬 ssl 은 3.13 전에는 PSK 를 지원하지 않아, TLS 상대는 `openssl s_client` 로 띄운다 (저장소 코드를 쓰지 않는다).
encapsulation 바이트는 test_eip_oracle.py 의 원시 인코더로 만든다.
"""
import os
import select
import shutil
import socket
import struct
import subprocess
import time

import pytest

from conftest import Dut, dut_path, free_port, known_defect
from test_eip_oracle import encap

PSK_HEX = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
OPENSSL = shutil.which("openssl")

pytestmark = pytest.mark.skipif(OPENSSL is None, reason="openssl CLI 없음")


class TlsPeer:
    """openssl s_client 를 표준 입출력 파이프로 쓰는 TLS-PSK 연결."""

    def __init__(self, port, psk_hex=PSK_HEX):
        self.proc = subprocess.Popen(
            [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-tls1_2", "-psk_identity", "eip",
             "-psk", psk_hex, "-cipher", "PSK-AES128-CBC-SHA256", "-quiet"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)

    def _read(self, n, deadline):
        out = b""
        while len(out) < n:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.proc.stdout], [], [], left)[0]:
                raise TimeoutError(f"응답 없음 ({len(out)}/{n} 바이트)")
            chunk = os.read(self.proc.stdout.fileno(), n - len(out))
            if not chunk:
                raise ConnectionError("TLS 연결이 닫힘")
            out += chunk
        return out

    def request(self, raw, timeout=3.0):
        deadline = time.monotonic() + timeout
        try:
            self.proc.stdin.write(raw)
        except BrokenPipeError as e:
            raise ConnectionError("TLS 연결이 닫힘") from e
        hdr = self._read(24, deadline)
        return hdr + self._read(struct.unpack_from("<H", hdr, 2)[0], deadline)

    def close(self):
        self.proc.kill()
        self.proc.wait()
        self.proc.stdin.close()
        self.proc.stdout.close()


@pytest.fixture
def tls_dut():
    tcp, udp, sec = free_port(), free_port(), free_port()
    d = Dut([dut_path("eip_oracle_adapter"), "--tcp-port", tcp, "--udp-port", udp,
             "--secure-tcp-port", sec, "--psk-hex", PSK_HEX], tcp)
    d.sec_port = sec
    peers = []

    def connect(**kw):
        p = TlsPeer(sec, **kw)
        peers.append(p)
        return p

    d.connect = connect
    yield d
    for p in peers:
        p.close()
    d.stop()


def register(peer):
    rsp = peer.request(encap(0x0065, struct.pack("<HH", 1, 0)))
    session = struct.unpack_from("<I", rsp, 4)[0]
    assert struct.unpack_from("<H", rsp)[0] == 0x0065 and session != 0, rsp.hex()
    return session


def assert_alive(peer, why):
    try:
        rsp = peer.request(encap(0x0063, b""))
    except (ConnectionError, TimeoutError) as e:
        pytest.fail(f"{why} 뒤 다른 정상 TLS 접속이 끊겼다: {e}")
    assert struct.unpack_from("<H", rsp)[0] == 0x0063, rsp.hex()


def test_tls_session_answers_repeated_requests(tls_dut):
    """대조: 방해가 없으면 s_client 접속이 계속 응답을 받는다."""
    peer = tls_dut.connect()
    register(peer)
    for i in range(3):
        time.sleep(0.05)
        assert_alive(peer, f"요청 {i}")


def _garbage(d):
    with socket.create_connection(("127.0.0.1", d.sec_port), timeout=2) as s:
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        time.sleep(0.1)


def _wrong_psk(d):
    bad = d.connect(psk_hex="ff" * 32)
    try:
        bad.request(encap(0x0063, b""), timeout=1.0)
    except (ConnectionError, TimeoutError):
        return
    pytest.fail("틀린 PSK 로 응답을 받았다 (전제 실패)")


# OpenSSL SSL_get_error(3): "the current thread's error queue must be empty before the TLS/SSL I/O operation is
# attempted, or SSL_get_error() will not work reliably." 한 접속의 실패가 큐에 남으면 다음 접속의 WANT_READ 가 SSL_ERROR_SSL 로 읽힌다.
@known_defect("A20261227-1", "TLS 접속 하나의 실패 (쓰레기 바이트·틀린 PSK) 가 OpenSSL 오류 큐에 남아, "
              "같은 스레드가 처리하는 다른 정상 TLS 접속을 끊는다 (인증 전 원격 DoS)")
@pytest.mark.parametrize("attack", [_garbage, _wrong_psk], ids=["garbage", "wrong-psk"])
def test_bad_tls_peer_does_not_drop_others(tls_dut, attack):
    peer = tls_dut.connect()
    register(peer)
    assert_alive(peer, "등록")
    attack(tls_dut)
    time.sleep(0.05)
    assert_alive(peer, attack.__name__)
