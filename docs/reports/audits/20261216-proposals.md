# 2026-12-16 — 제안 선별 (#303 "발견한 다른 문제")

- 기준 커밋: `main` `4fac28b` (#303 병합 직후).
- 출처: #303 (큐 77, A20261012-1) PR 본문 "발견한 다른 문제" 1·2.
- 판단: 검증 담당 (루틴 직접, 재현 + 문서 대조).
- 결과: 새 큐 160 (A20261216-1). 2 는 큐 159 (SLMP 문서) 비고에 붙인다.

## A20261216-1. SLMP 클라이언트 응답 대기가 recv 조각마다 다시 걸린다 (낮음)

**문제:** 클라이언트 응답 수신 `recv_exact` 는 조각마다 `wait_fd(fd, 0, timeout_ms)` 를 새로 부른다. 응답을 조금씩 흘리는 상대
(느린 게이트웨이, 고장 난 모듈, 악의적 상대)에게는 요청 하나의 전체 대기가 `resp_timeout_ms` (기본 감시 타이머 0x0010 → 4 s + 1 s = 5 s,
A20261012-1) 의 몇 배로 늘어나고, 그동안 그 클라이언트의 읽기·쓰기가 묶인다. 헤더(9 B)와 본문을 따로 `recv_exact` 하므로
조각이 2개만 있어도 대기가 두 번 걸린다. #303 이전 (`timeout_ms` 를 감시 타이머로 올리던 때) 부터 있던 결함이다.

**근거 (파일:줄, 기준 커밋 `4fac28b`):**
- `stacks/slmp/src/slmp_stack.c:781-802` `recv_exact` — 루프 안에서 `wait_fd(fd, 0, timeout_ms)` 를 조각마다 호출.
- 같은 파일 `:889` (헤더 9 B), `:908` (본문) — 각각 `s->resp_timeout_ms` 로 따로 부른다.
- 입문서 `docs/protocols/slmp.md` 6.4·6.5 "소켓 타임아웃 > 감시 타이머 (0.5~1 초 길게)" — 요청 하나의 응답 시간에 대한 대기다.
- 오라클 구현체 pymodbus `sync_get_response` 는 요청 하나에 전체 deadline 을 둔다. 같은 유형의 Modbus 결함 A20261213-3 (큐 155).

**재현:** `tests/oracle/test_slmp_oracle.py::test_client_response_wait_is_per_transaction` 를 `--runxfail` 로 돌린다.
가짜 PLC 가 정상 응답 13 B 를 3 s 간격 조각으로 보낸다 (`chunk5`: 5 B 씩 3 조각, 완료 9 s / `header_then_body`: 헤더 9 B 를 3 s, 본문을 6 s).

```
E       AssertionError: [(1, 0, 4660)]      # chunk5 — 9.0 s 걸려 성공 (-ETIMEDOUT 이어야)
E       AssertionError: [(1, 0, 4660)]      # header_then_body — 6 s 걸려 성공
```

루틴 하네스 (`slmp_oracle_client`, #303 병합본): `gap=3.0s chunks=5B elapsed=9.01s out=READ 1 0 1234`.
대조군 `test_client_reads_response_split_within_wait` (0.3 s 간격, 0.9 s 에 완료) 는 지금도 통과한다.

**기대값과 출처:** 요청 송신 뒤 `resp_timeout_ms` 안에 응답 전체 (헤더 + 본문) 가 오지 않으면 `-ETIMEDOUT` 으로 끝내고,
T10-2 규칙대로 소켓을 닫고 백오프한다. 근거는 위 입문서 6.4·6.5 와 pymodbus 전체 deadline.

**수정 범위:** `stacks/slmp/`, `tests/`.
- `client_transact` 에서 송신 직후 deadline (monotonic) 을 한 번 정하고, 헤더·본문 수신 모두 남은 시간으로 기다린다.
- `connect()` 대기 (사용자 `timeout_ms`) 와 서버 쪽 수신은 바꾸지 않는다.

**완료 조건:** `test_client_response_wait_is_per_transaction` 두 경우 통과 (`A20261216-1` 표시 삭제), 대조군
`test_client_reads_response_split_within_wait`·`test_client_waits_past_monitoring_timer_for_abnormal_response` 그대로.

## 큐 159 보강 — `docs/protocols/slmp.md` 의 `timeout_ms` 설명이 #303 이전

`4fac28b` 기준:
- `:1517` (`protocol_params` 표) — `timeout_ms` 를 "소켓 타임아웃" 으로만 적는다. #303 뒤 `timeout_ms` 는 `connect()` 와 송신 대기,
  클라이언트 응답 대기는 `max(timeout_ms, monitoring_timer × 250 + 1000)` 이다 (`docs/slmp_stack.md` 6.1 은 #303 에서 고쳤다).
- `:1854` (11.3 유지보수 메모 "소켓 타임아웃 기본값") — "`timeout_ms` 기본을 감시 타이머 시간 + 여유로". #303 뒤 `timeout_ms` 기본은
  1000 그대로이고 응답 대기만 따로 계산한다.
