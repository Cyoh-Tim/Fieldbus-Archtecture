# 2026-12-20 — 제안 선별 (#314 "발견한 다른 문제")

- 기준 커밋: `main` `6188a4f` 오라클 빌드 (PN 어댑터·스택은 #314 병합본 `3d60b03` 과 같다 — #314 는 PN 어댑터를 바꾸지 않았다).
- 출처: #314 (큐 82, A20261017-1) PR 본문 "발견한 다른 문제" 1·2.
- 판단: 검증 담당 (루틴 직접, 재현 + 인수인계 대조).
- 결과: 새 큐 163 (A20261220-3). 2 는 큐 151 (EIP·PN 문서) 비고에 붙인다.

## A20261220-3. PN 어댑터의 장치 최소 주기가 `cycle_ms` 를 따르지 않는다 (중간)

**문제:** 스택은 Connect 의 IOCR 주기 (SCF×RR×31.25 µs) 가 `cfg.cycle_us` 보다 짧으면 `DB 81 02 0B` 로 거부한다 (T5 PN, `pn_rpc.c` 의
"cfg.cycle_us is the fastest update the device can produce"). 그런데 어댑터는 `cycle_us` 를 `protocol_params.cycle_us` (없으면 8000) 에서만 정하고
`cycle_ms` 를 보지 않는다. `cycle_ms` 16 에 `cycle_us` 를 생략하면 8 ms Connect 를 수락하지만, 데몬은 16 ms 마다 `poll_cycle` 을 돌리므로 실제 갱신은
16 ms 다. EIP A20261017-1 (큐 82, #314) 과 같은 유형이고, #314 가 넣은 `set_cycle_ms` 콜백을 PN 어댑터가 아직 구현하지 않는다.

**근거 (파일:줄, 기준 커밋 `3d60b03`):**
- `adapters/profinet/profinet_adapter.c:453` — `cfg.cycle_us = 8000;`, `:520-522` — `protocol_params.cycle_us` 만 읽는다. `set_cycle_ms` 미구현.
- `stacks/profinet/src/pn_rpc.c:1388-1389`, `:1439` — `SCF×RR×31.25 µs < cfg.cycle_us` → ErrorCode2 11.
- 인수인계 T5 (`docs/reports/structure_handoff_20260930.md` "T5") — "실제 최소 송신 간격은 `cycle_ms`", "PN: Connect 에서 IOCR 주기가 최소 주기보다
  짧으면 PNIO 에러로 거부". 근거 구현 p-net `pf_cmdev.c` (MinDeviceInterval > SCF×RR → FAULTY_IOCR_BLOCK_REQ / 11).

**재현:** `tests/oracle/test_pn_oracle.py::test_adapter_min_cycle_follows_cycle_ms` 를 `--runxfail` 로 돌린다
(`cycle_ms` 16, `cycle_us` 생략 config 의 `fb_open` 에 `connect_pdu(scf=32, rr=8)`).

```
E           AssertionError: PNIOStatus 00000000
```

대조군 `test_adapter_min_cycle_from_cycle_us_param` (`cycle_us` 16000 명시 → `DB81020B`) 와
`test_adapter_cycle_ms_16_accepts_16ms_connect` (SCF 32×RR 16 → RTC1 송신) 는 지금도 통과한다.

**기대값과 출처:** 장치 최소 주기 = `cycle_ms×1000` µs (`cycle_us` 를 더 크게 주면 그 값). 인수인계 T5, p-net MinDeviceInterval.

**수정 범위:** `adapters/profinet/`, `tests/`.
- `set_cycle_ms` 콜백을 구현하고 `cfg.cycle_us = max(cycle_ms×1000, protocol_params.cycle_us)`. `cycle_us` 가 작으면 `LOG_WARN` 후 올린다
  (#314 의 EIP 어댑터와 같은 방식). 코어·`protocol_adapter.h` 는 바꾸지 않는다 (#314 로 이미 있음).
- GSDML `MinDeviceInterval` 은 고정 파일이라 이 항목 범위 밖이다 (`cycle_ms` 를 바꾸면 GSDML 도 맞춰야 한다는 T5 메모 그대로).

**완료 조건:** `test_adapter_min_cycle_follows_cycle_ms` 통과 (`A20261220-3` 표시 삭제), 대조군 2개 그대로.

## 큐 151 보강 — `docs/protocols/ethernetip.md:2173` `rpi_us` 행 (#314 뒤 낡음)

`protocol_params.rpi_us` 행이 "장치 최소 Class 1 RPI(µs). 더 짧으면 `0x01`/`0x0112`" 로만 적는다. #314 뒤 실제 최소는
`max(cycle_ms×1000, rpi_us)` 이고, `rpi_us` 가 더 작으면 `LOG_WARN` 후 올린다.
