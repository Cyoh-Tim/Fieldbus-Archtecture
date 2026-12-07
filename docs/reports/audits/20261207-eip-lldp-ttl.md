# 2026-12-07 — EIP LLDP TTL 곱셈 오버플로 (11단계 제안 선별, #274)

- 기준 커밋: `main` `6e84f91` (#273 병합 직후). 재현은 `68758e7` 에서도 같다 (`eip_lldp.c` 변경 없음).
- 출처: #274 (`[구현 제안]`, #243 작업 중 로컬 CI `fuzz` job 실패로 발견).
- 결과: 큐 1건 (A20261207-1).

## A20261207-1. EIP LLDP TTL 계산이 `uint16_t × uint16_t` 를 `int` 로 곱해 signed overflow (UB), 곱이 65535 를 넘으면 TTL 이 잘림 (높음)

**문제:** `eip_lldp_build` 는 TTL 을 `(uint16_t)(s->lldp_tx_interval_sec * s->lldp_tx_hold)` 로 만든다. 두 피연산자가 `int` 로
승격되므로 곱이 `INT_MAX` 를 넘으면 (예: 64816 × 64816) signed integer overflow 로 정의되지 않은 동작이다. 두 값은 네트워크에서
인증 없이 바꿀 수 있다: CIP `Set_Attribute_Single` Class `0x109` (LLDP Management) Instance 1 Attribute 2 (`msgTxInterval`,
`< 1` 만 1 로 보정) / Attribute 3 (`msgTxHold`, 검사 없음). UB 가 아니어도 `(uint16_t)` 절삭이라 곱이 65535 를 넘으면 TTL 이
틀린다: 256 × 256 → 0 → 대체값 120, 300 × 300 → 24464. IEEE 802.1AB 의 TTL 은 `msgTxInterval × msgTxHold` 를 65535 로
제한한 값이다 (잘라 내지 않는다).

**높음으로 둔 이유:** #273 뒤 `fuzz` job 은 UBSan 위반을 실패로 친다. `fuzz_eip_io` 는 상태를 누적하며 퍼징하므로 이 경로에
닿으면 로컬 CI 가 확률적으로 FAIL 하고, 그러면 무관한 PR 의 검증·병합이 막힌다 (#274 가 그렇게 발견됐다).
2026-12-07 검증 담당 로컬 CI 5회 (main, #271, #272, #275, #276 체인) 에서는 재발하지 않았다.

**근거 (파일:줄, 기준 커밋 `6e84f91`):**
- `stacks/ethernetip/src/eip_lldp.c:74` — `uint16_t hold = (uint16_t)(s->lldp_tx_interval_sec * s->lldp_tx_hold);`, 그 아래 `hold == 0` 이면 120.
- `stacks/ethernetip/src/eip_cip.c:699-712` — Attribute 2/3 쓰기. Attribute 3 은 범위 검사가 없다.
- `stacks/ethernetip/src/eip_stack.c:178-184` — 기본값 interval 30 (cfg 0 일 때), hold 4 → TTL 120.

**재현 (검증 담당, 스크래치 하네스):** `eip_stack_t` 를 0 으로 만들고 두 필드를 직접 넣은 뒤 `eip_lldp_build` 를 부른다.
`-fsanitize=undefined -fno-sanitize-recover=all` 빌드:

```
stacks/ethernetip/src/eip_lldp.c:74:56: runtime error: signed integer overflow: 64816 * 64816 cannot be represented in type 'int'
    #0 in eip_lldp_build stacks/ethernetip/src/eip_lldp.c:74:56
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior stacks/ethernetip/src/eip_lldp.c:74:56
rc=1
```

sanitizer 없이 같은 하네스: `64816×64816 → TTL 59648`, `256×256 → TTL 120`, `300×300 → TTL 24464`.

**수정 범위:** `stacks/ethernetip/`, `tests/`.

**완료 조건:**
- 새 단위 테스트가 interval·hold 의 경계값 (1×1, 30×4, 256×256, 300×300, 65535×65535, hold 0) 으로 `eip_lldp_build` 의 TTL TLV 를 읽어
  `min(interval × hold, 65535)` 인지 확인하고, UBSan (`-fno-sanitize-recover`) 빌드에서 진단 없이 통과한다. 수정 전에는 실패한다.
- 기본값 (30 × 4 = 120) 과 hold 0 → 120 대체 동작은 그대로다.
- Attribute 2/3 의 입력 범위를 제한할지는 이 항목에서 정하지 않는다 (ODVA LLDP Management 객체의 범위 사양 원문 없음).
  제한이 필요하다고 보면 PR 에 `[Claude 확인 요청]` 으로 근거를 적는다.
- 로컬 CI 전부 PASS.
