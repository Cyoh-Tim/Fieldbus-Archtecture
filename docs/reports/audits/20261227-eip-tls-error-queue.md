# 2026-12-27 — EIP TLS: 한 접속의 실패가 다른 TLS 접속을 끊음 (#335 검증 중 발견)

- 기준 커밋: `main` `a0700c5` (#335 병합 직후). #335 이전 `main` (`c58202d`) 에서도 같다.
- 출처: #335 (큐 99, A20261028-1) 검증 중 코드 검토. PR 본문의 "발견한 다른 문제" 는 없음이다.
- 판단: 검증 담당 (루틴 직접 재현).
- 결과: 큐 165 (A20261227-1, 높음). v0.2.0 릴리스 게이트 기준 (b) 에 들어 게이트 표에 더한다.

## A20261227-1. TLS 접속 하나의 실패가 OpenSSL 오류 큐에 남아 다른 정상 TLS 접속을 끊는다 (인증 전 원격 DoS)

**문제:** 스택은 모든 TLS 접속을 한 스레드에서 차례로 처리한다. OpenSSL 의 오류 큐는 스레드마다 하나인데, `SSL_accept`·`SSL_read`·
`SSL_write` 앞에서 비우지 않는다. 한 접속의 핸드셰이크나 레코드가 실패하면 오류가 큐에 남고, 다음 접속이 "읽을 것 없음"
(`WANT_READ`) 으로 돌아올 때 `SSL_get_error` 가 큐의 옛 오류를 보고 `SSL_ERROR_SSL` 을 돌려준다. 스택은 그 정상 접속을 끊는다.

공격자는 PSK 를 몰라도 된다. TLS 포트에 아무 바이트나 보내면 연결돼 있던 정상 스캐너의 TLS 접속이 끊긴다. 반복하면 TLS 를 계속 쓸 수 없다.
`security_class` 2 (TLS 포트를 여는 설정) 에서만 해당한다. 평문 TCP 와 UDP I/O 는 이 경로를 지나지 않는다.

**근거 (파일:함수):** `stacks/ethernetip/src/eip_sec.c` — `SSL_get_error` 를 부르는 네 곳: `tls_handshake` (`:528`), `flush_tls_tx` (`:542`),
`send_tls_response` (`:566`), `tls_service` (`:662`). 파일 전체에 `ERR_clear_error` 가 없다.

**재현 (오라클, DUT `eip_oracle_adapter --secure-tcp-port … --psk-hex …`, 정상 접속은 `openssl s_client`):**
`tests/oracle/test_eip_tls_oracle.py::test_bad_tls_peer_does_not_drop_others` 를 `--runxfail` 로 돌린다 (3회 모두 같음).

```
[garbage]    Failed: _garbage 뒤 다른 정상 TLS 접속이 끊겼다: TLS 연결이 닫힘       (TLS 포트에 "GET / HTTP/1.0" 전송)
[wrong-psk]  Failed: _wrong_psk 뒤 다른 정상 TLS 접속이 끊겼다: TLS 연결이 닫힘     (틀린 PSK 로 핸드셰이크)
2 failed, 1 passed
```

핸드셰이크를 마친 접속이 깨진 레코드를 보내도 같다 (스크래치 C 클라이언트, OpenSSL 3.0.13).
네 곳의 SSL 호출 바로 앞에 `ERR_clear_error()` 를 넣은 시험 빌드에서는 3회 모두 `3 passed` 다.

**기대값과 출처:** OpenSSL `SSL_get_error(3)` — "The current thread's error queue must be empty before the TLS/SSL I/O operation is
attempted, or SSL_get_error() will not work reliably." 대조 테스트 `test_tls_session_answers_repeated_requests` 는 방해가 없으면 같은 접속이
계속 응답을 받는 것을 보인다.

**수정 범위:** `stacks/ethernetip/`, `tests/`. `SSL_accept`·`SSL_read`·`SSL_write` 를 부르기 바로 전에 `ERR_clear_error()` 를 부른다.
`SSL_shutdown` 등 실패를 남길 수 있는 다른 호출이 있어도, 다음 I/O 앞에서 비우면 된다. 공용 도우미로 묶어 빠뜨리지 않게 하는 것을 권한다.

**완료 조건:** `test_bad_tls_peer_does_not_drop_others` 2개 통과 (`A20261227-1` 표시 삭제), 대조 테스트와 기존 TLS 단위 테스트
(`test_eip_t_a20261028_1`, `test_eip_t_a20261112_1`) 그대로 통과. 단위 테스트로 "정상 접속 유지 중 다른 접속의 핸드셰이크 실패" 를 보인다.

## 오라클 추가

- `tests/oracle/test_eip_tls_oracle.py` (새 파일): 저장소에 처음 넣는 TLS 경로 오라클이다. 파이썬 `ssl` 이 3.13 전에는 PSK 를 지원하지 않아
  상대를 `openssl s_client` 로 띄운다. `openssl` CLI 가 없으면 건너뛴다.
- `tests/oracle/dut/eip_oracle_adapter.c`: `--secure-tcp-port N --psk-hex HEX` 선택 옵션. 주지 않으면 지금까지와 같다 (`security_class` 0).
