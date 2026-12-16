# 2026-12-15 — 제안 선별 (#299 "발견한 다른 문제") + #289 문서 후속

- 기준 커밋: `main` `518b432` (#289·#299 병합 직후).
- 출처: #299 (큐 76) PR 본문 "발견한 다른 문제", #289 (큐 80·86) 검증 코멘트 7610028270 의 참고 항목 (opus 정적 리뷰).
- 판단: 검증 담당 (루틴 직접, 문서 대조).
- 결과: 새 큐 없음. 큐 151 (EIP·PN 문서) 과 큐 159 (SLMP 문서) 비고에 위치를 붙인다.

## 큐 151 보강 — `docs/protocols/ethernetip.md` 가 #289 이전 Forward Open 경로·연결 종류를 적는다

`518b432` 기준:
- `:1231-1234` (5.6.x) — 경로의 인스턴스를 "순서·역할 구분 없음" 으로 모으고 `fo_path_matches_asm()` 이 output·input 둘 다 있으면 통과, config 는 검사하지 않는다고 적는다.
  #289 뒤 `fo_path_ok` 는 위치 기반 (config → 소비 → 생산) 이고, config 인스턴스가 틀리면 `0x0315`, 연결점이 틀리면 `0x0117` 이다.
- `:1622-1624` (6.6) — Input Only·Listen Only 미지원, 멀티캐스트 T→O 를 `0x0124` 로 거절한다고 적는다. #289 뒤 heartbeat 152/153, 멀티캐스트 생산·공유, Listen Only `0x0119` 를 지원한다.
- `:2243` — "스택도 T→O 멀티캐스트를 거절한다". `:2275` — Input Only / Listen Only / 멀티캐스트 T→O "없음".
결정과 기대값은 [20261209-q80-decisions.md](20261209-q80-decisions.md) 를 따른다.

## 큐 159 보강 — `docs/protocols/slmp.md` 가 #299 이전 사이클 구동을 적는다

`518b432` 기준 (#299 "발견한 다른 문제" 를 읽어서 확인):
- `:309` — `run_cycle_loop` 가 매 `cycle_ms` 마다 `poll_cycle`.
- `:953-959` — `poll_cycle` 이 포인트마다 `remote_sync_read` (#293 뒤 함수 이름도 바뀜), 사이클 마감 놓침 경고.
- `:1447` — "주기 폴링 `slmp_poll_cycle`".
- `:1468` — `loop (cycle_ms): a->poll_cycle(a)`.
#299 뒤 서버(시뮬)는 `slmp_stack_wait_fds` 로 이벤트 구동, 클라이언트는 `poll_interval_ms` 로 읽기 주기를 따로 둔다 (`docs/slmp_stack.md` 는 #299 에서 고쳤다).
