# 2026-12-03 — EIP 입문서 후속 (#261 제안 선별)

- 영역: EtherNet/IP 문서 (11단계 제안 선별)
- 출처: PR #261 (A20261011-2, 큐 70) "발견한 다른 문제" 1~7
- 기준 커밋: `f257774` (main, #261 병합 직후). 줄번호는 그 커밋의 `docs/protocols/ethernetip.md` 기준이다.
- 판단: 검증 담당 (기본 모델). 함수 이름으로 코드를 대조했다.
- 큐 추가: 1개 (A20261203-1 → 큐 148, 문서만).

## A20261203-1. EIP 입문서에 남은 낡은 서술 7곳 (#261 목록 밖)

**문제:** 큐 70 (#261) 은 이슈 목록의 서술만 고쳤다. `docs/protocols/ethernetip.md` 에는 그 뒤 병합된 수정과 맞지 않는 서술이 더 있다.

| # | 위치 (근처) | 지금 서술 | 지금 코드 | 근거 |
|---|---|---|---|---|
| 1 | `:417`, `:455`, 부록 D20 | ACD 충돌 때 Identity State 를 2 로 둔다 | `eip_identity_state` 는 `device_state` (초기 3) 를 돌려주고, ACD 때는 Status bit 8 만 올린다 | `eip_cip.c` `eip_identity_state`, `eip_identity_status` |
| 2 | `:1130`, 부록 D4 | O→T 연결 ID 를 요청값이 0 이 아니면 에코한다 | O→T 는 늘 `alloc_conn_id`. T→O 만 요청값이 0 이 아니면 그 값을 쓴다 | `eip_cm.c` `eip_cm_forward_open` |
| 3 | `:1113`, `:870` | transport 바이트를 읽고 버린다 / Class 3 FO 가 성공한다 | Class 1 cyclic 이 아니면 `0x01`/`0x0103` 으로 거절 | `eip_cm.c` transport 검사 |
| 4 | `:712`, `:870` | SendUnitData 는 encapsulation status `0x0001` | 등록된 세션이면 응답 길이 0, 세션이 없으면 `0x0064` | `eip_encap.c` `EIP_CMD_SENDUNITDATA` |
| 5 | `:1397` | O→T 마다 출발지 IP 를 T→O 목적지로 덮어쓴다 | `t2o_dst_fixed` 가 0 일 때 한 번만 넣고 그 뒤 고정 | `eip_io.c` |
| 6 | `:2706`, 부록 D5 | FO 실패 general 이 `0x20`/`0x05`/`0x02` | `cm_fail` 은 general 을 늘 `0x01` 로 두고 triad·remaining path size 를 붙임 | `eip_cm.c` `cm_fail` |
| 7 | `:2230` | Param1 링크 경로는 placeholder | #257 이후 Param1 은 `,,` (링크 없음) | `stacks/ethernetip/eds/FieldbusSensor.eds` |

**기대값과 출처:** 각 줄의 "지금 코드" 칸. 검증 담당이 함수 이름으로 대조했다 (1~6 은 해당 함수·상수를 직접 확인 — 6 은 `cm_fail` 의 `CIP_STATUS_CONN_FAILURE`, 7 은 #257 의 EDS).

**수정 범위:** `docs/` 만 (`docs/protocols/ethernetip.md`). 코드·테스트·`tests/oracle/` 는 바꾸지 않는다.

**완료 조건:** 위 7줄을 지금 코드에 맞게 고치고, PR 설명에 줄마다 수정 전 → 수정 후와 근거 (함수 이름) 를 적는다.
코드가 이 표와 다르면 문서를 맞추지 말고 `[Claude 확인 요청]` 으로 묻는다. `local_ci.py` 전체 PASS.
