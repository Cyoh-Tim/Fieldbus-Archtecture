# 2026-12-12 — 제안 선별 (#290 "발견한 다른 문제")

- 기준 커밋: `main` `e75ec6d` (#290 병합 직후).
- 출처: #290 (큐 127, A20261115-1) PR 본문 "발견한 다른 문제".
- 판단: 검증 담당 (루틴 직접, 코드 읽기).
- 결과: 큐 1건 (A20261212-1, 낮음).

## A20261212-1. `fuzz_pn_eth` 의 O→T 주입이 CycleCounter 를 늘 1 로 보내, #290 뒤 두 번째 입력부터 O→T 경로에 닿지 않는다 (낮음)

**문제:** `tests/fuzz/fuzz_pn_eth.c` `inject_rtc1` 은 O→T RTC1 의 CycleCounter 를 매번 `1` 로 쓴다. 하니스는 AR 을 프로세스 동안 유지한다
(`ensure_ar` 는 AR 이 내려갔을 때만 Connect). #290 (A20261115-1) 뒤 스택은 p-net `pf_cpm_check_cycle` 처럼 CycleCounter 가 새 값
(차이 1..61440) 이 아닌 프레임을 버리므로, 첫 입력 뒤로는 `inject_rtc1` 프레임이 `consume_output_csdu` 와 DataStatus 판정까지 가지 못한다.
퍼저는 계속 PASS 하지만 O→T 소비 경로의 커버리지가 사실상 사라진다.

**근거 (파일:줄, 기준 커밋 `e75ec6d`):**
- `tests/fuzz/fuzz_pn_eth.c:210-231` `inject_rtc1` — `pn_wr_be16(pay + n, 1);`
- `tests/fuzz/fuzz_pn_eth.c:192-202` `ensure_ar` — AR 이 살아 있으면 다시 Connect 하지 않는다. `:403-410` `LLVMFuzzerTestOneInput` 은 `g_open` 을 입력 사이에 유지한다.
- `stacks/profinet/src/pn_rt.c` `rt_cycle_new` (#290) — `diff == 0 || diff > 61440` 이면 0 (버림).

**수정 범위:** `tests/` (`tests/fuzz/fuzz_pn_eth.c` 만).
- `inject_rtc1` 이 호출마다 CycleCounter 를 늘린다 (예: 정적 카운터 `+= 32`). 입력 바이트로 CycleCounter·DataStatus 를 고르는 모드를 두면
  `rt_cycle_new` 의 버림 경로와 DataValid=0 경로도 퍼징된다 (선택).
- CTT `pn_plugin.c` 의 같은 수정 (#290 의 `++priv->ot_cycle`) 과 같은 방식이다.

**완료 조건:** `fuzz_pn_eth` 를 짧게 돌린 커버리지 (`-print_final_stats=1` 의 `cov`) 가 수정 전보다 줄지 않고, 단위 확인 (스크래치 또는
PR 설명) 으로 두 번째 입력의 O→T 가 출력 이미지를 바꾸는 것을 보인다. 로컬 CI `fuzz` job PASS.
