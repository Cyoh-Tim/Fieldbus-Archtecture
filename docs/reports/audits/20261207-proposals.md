# 2026-12-07 — 구현 에이전트 제안 선별 (#274, #272·#275 "발견한 다른 문제")

- 기준 커밋: `main` `6e84f91` (#273 병합 직후) 에서 A20261207-1 을 재현했다. A20261207-2 는 `68758e7` (#272·#275 병합 뒤) 기준이다.
- 출처: #274 (`[구현 제안]`, #243 작업 중 로컬 CI `fuzz` job 실패로 발견), #272·#275 PR 본문의 "발견한 다른 문제".
- 결과: 큐 2건 (A20261207-1, A20261207-2).

| 제안 | 판단 | 처리 |
|---|---|---|
| #274 (= #275 발견 1) EIP LLDP TTL 오버플로 | 재현됨 | A20261207-1 |
| #272 발견 1 `ethernetip.md` 5.7 Forward Close 에 IP 검사 없음 | 사실 (#272 뒤 낡음) | A20261207-2 |
| #272 발견 2 `ethernetip.md` 6.7 "없어도 성공" | 사실 (5.7·코드는 `0x01/0x0107`). 큐 70 (#251, 닫힘) 이 5.7 만 고쳤다 | A20261207-2 |
| #275 발견 2 `profinet.md` 기본 MAC 서술 | 사실 (#275 뒤 낡음) | A20261207-2 |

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

## A20261207-2. EIP·PN 입문서가 #272·#275 이전 동작을 적는다 (문서)

**문제:** #272 (A20261012-2) 와 #275 (A20261007-2) 병합 뒤 입문서 서술 4곳이 코드와 다르다.

**근거 (파일:줄, 기준 커밋 `68758e7`):**
1. `docs/protocols/ethernetip.md:1346-1348` (5.7) — "`eip_cm_forward_close()` 는 triad 가 맞는 슬롯만 비운다". #272 뒤에는
   triad 가 맞아도 Forward Close 를 보낸 TCP/TLS 상대 IP 가 Forward Open 때 기록한 originator IP 와 다르면 연결을 두고
   `CE 00 0F 00` + triad + `00 00` (General 0x0F, 추가 상태 없음) 으로 답한다. 한쪽 IP 가 0 (mock) 이면 검사하지 않는다
   (`stacks/ethernetip/src/eip_cm.c` `eip_cm_forward_close`).
2. `docs/protocols/ethernetip.md:1630` (6.7) — "**Forward Close**: triad 로 찾아 해제. [저장소] 는 없어도 성공 (5.7)."
   5.7 (1347행) 과 코드는 없는 triad 에 `0x01`/`0x0107` 이다 (`tests/test_eip_t11_3.c` missing-connection 케이스가 고정).
   큐 70 (#251) 은 5.7 의 같은 서술만 고쳤다.
3. `docs/protocols/profinet.md:109-110` (0.5) — "이 저장소 기본값 `02:FB:00:00:00:01` 이 이것이다 ([pn_stack.c:66-75])".
   #275 뒤 이 값은 사용자 MAC 이 없고 인터페이스 MAC 을 못 얻을 때 (mock, `ARPHRD_ETHER` 아님, 0 MAC) 의 대체값이다.
   실제 Ethernet 인터페이스에서는 `pn_eth_open` 이 `SIOCGIFHWADDR` 로 읽은 인터페이스 MAC 을 쓴다. 기본값 블록은 이제 `pn_stack.c:73-82`.
4. `docs/protocols/profinet.md:223` (0.11 예제 환경 표) — "디바이스 MAC `02:fb:00:00:00:01` (스택 기본값)". 예제가 mock 기준이라는 것과
   실 인터페이스에서는 그 인터페이스 MAC 이 된다는 것을 적어야 한다 (`docs/ctt_lab.md` 랩은 dut veth MAC 을 이 값으로 맞추므로 결과가 같다).

**재현:** 1·2 는 #272 검증의 오라클 `test_forward_close_from_other_ip_rejected` (head PASS) 와 `test_eip_t_a20261012_2` 출력,
3·4 는 #275 검증의 랩 `test_pnlab_device_uses_interface_mac` (head PASS: DCP 출발지 = 인터페이스 MAC) 으로 동작을 확인했다.

**수정 범위:** `docs/`.

**완료 조건:** 위 4곳을 현재 코드에 맞춘다 (함수 이름 링크, 줄번호는 함수 기준). 코드·테스트 변경 없음.

