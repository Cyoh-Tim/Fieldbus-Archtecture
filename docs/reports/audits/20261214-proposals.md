# 2026-12-14 — 제안 선별 (#296 "발견한 다른 문제")

- 기준 커밋: `main` `8eaeeb6` (#296 병합 직후).
- 출처: #296 (큐 73, A20261011-5) PR 본문 "발견한 다른 문제" 2건.
- 판단: 검증 담당 (루틴 직접).
- 결과: 큐 126 비고 보강 1건, 새 큐 1건 (A20261214-1, 문서).

| 제안 | 판단 | 처리 |
|---|---|---|
| `slmp_stack_read_bits`/`write_bits` 의 `head + quantity > lim` `uint32_t` 넘침 | 재현됨 (아래) | 큐 126 (A20261114-1, 워드 경로 같은 유형) 비고에 붙임 |
| `docs/protocols/slmp.md` 11.3·11.4·부록 D-1 의 옛 상한 | 사실 (읽어서 확인) | A20261214-1 |

## 큐 126 보강 — 비트 경로도 같은 넘침

`stacks/slmp/src/slmp_stack.c` `slmp_stack_read_bits` (`:456`) 와 `slmp_stack_write_bits` (`:481`) 도 `if (head + quantity > lim)` 를 `uint32_t` 로 계산한다.
`head = 0xFFFFFFFF`, `quantity = 2` 면 합이 1 이 되어 검사를 통과하고 맵 밖을 읽는다. 와이어 요청은 24비트 선두라 원격으로는 닿지 않는다 (API·config 경로).

**재현 (검증 담당, #296 합친 sanitizer 빌드 `a96a254` 의 `libslmp_stack.a`, 스크래치 하네스):**
```
slmp_stack_read_bits(s, SLMP_DEV_M, 0xFFFFFFFFu, buf, 2)
==ERROR: AddressSanitizer: SEGV on unknown address …
SUMMARY: AddressSanitizer: SEGV … stacks/slmp/src/slmp_stack.c:462:16 in slmp_stack_read_bits
```
기대값: `-ERANGE` (큐 126 의 워드 경로와 같은 검사, `head > lim || quantity > lim - head`).

## A20261214-1. SLMP 입문서가 #296 이전 비트 단위 상한을 적는다 (문서)

**근거 (`8eaeeb6`):**
- `docs/protocols/slmp.md:1852` (11.3) — "3840점을 넘으면 `C051`"
- `docs/protocols/slmp.md:1870` (11.4) — "프레임 최대 2048B"
- `docs/protocols/slmp.md:2053` (부록 D-1) — "응답 데이터 최대 1920바이트라 한 번에 3840점까지. 그 위는 C051"

#296 뒤 `SLMP_FRAME_MAX` 4096, `SLMP_PAYLOAD_MAX` 3584 이고 서버는 비트 단위 7168점까지 읽고 쓴다 (7.2 절 표는 #296 에서 고쳤다).
**수정 범위:** `docs/`. **완료 조건:** 세 곳을 현재 상수·동작에 맞춘다. 코드·테스트 변경 없음.
