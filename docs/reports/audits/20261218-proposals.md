# 2026-12-18 — #305 확인 요청 답 (큐 82 보류) + 제안 선별 (#308 "발견한 다른 문제")

- 기준 커밋: `main` `a860a72` (#306 병합 직후).
- 출처: #305 (큐 82) `[Claude 확인 요청]` 코멘트 7796907451, #308 (큐 83) PR 본문 "발견한 다른 문제".
- 판단: 검증 담당 (루틴 직접, 코드·문서 대조).
- 결과: 새 큐 없음. 큐 82 보류 (담당자 결정 필요), 큐 151 (EIP·PN 문서) 비고에 위치를 붙인다.

## 큐 82 (A20261017-1) 보류 — 어댑터가 최상위 `cycle_ms` 를 받을 경로가 없다

`a860a72` 기준:
- `core/config_loader.c:79-82` — 최상위 `cycle_ms` 는 `daemon_config_t.cycle_ms` 에만 들어간다.
- 같은 파일 `:96-99` — 어댑터로 가는 `protocol_params_json` 은 `protocol_params` 서브객체뿐이다.
- `include/protocol_adapter.h` `init(self, protocol_params_json, points_json)` — "코어는 내용을 해석하지 않고 그대로 넘긴다". 다른 전달 경로 없음.
- `adapters/` 에서 최상위 `cycle_ms` 를 읽는 코드 없음 (주석만).

그래서 2026-10-17 보고서의 "`cycle_ms` 는 어댑터가 config 에서 직접 읽는다" 는 틀린 전제다 (검증 담당 오류).
오라클 `test_adapter_min_rpi_follows_cycle_ms` (최상위 `cycle_ms` 16, `rpi_us` 생략) 는 어댑터 범위만으로는 통과시킬 수 없다.

**담당자가 정할 것** (구현 에이전트가 제시한 선택지를 검증 담당이 정리):
1. **인터페이스 확장 (`protocol_adapter.h`):** 예를 들어 선택 콜백 `set_cycle_ms(self, int cycle_ms)` 를 두고 코어가 `init` 전에 부른다.
   구현하지 않은 어댑터는 영향 없음, 코어에 프로토콜 분기 없음 (`CLAUDE.md` 의 "인터페이스가 부족하다는 신호" 경로).
   PN 어댑터의 `cycle_us` 기본값 (지금 `protocol_params` 에서만) 도 같은 경로를 쓸 수 있다. 인터페이스 PR 은 담당자 병합.
2. **현행 유지:** 최소 RPI 는 `protocol_params.rpi_us` 로만 정한다. 큐 82 를 닫고 오라클 테스트는 기대를 바꾸지 않고 지운다
   (예제 config 는 이미 `rpi_us` 를 명시한다). 문서에 "`rpi_us` 는 `cycle_ms×1000` 이상으로" 를 적는다.
- 코어가 `protocol_params` JSON 에 `cycle_ms` 를 주입하는 방식은 위 "그대로 넘긴다" 계약을 깨므로 권하지 않는다.

권장: 1 (최소 RPI 가 실제 생산 주기와 어긋나는 문제를 코드로 막는다. 같은 필요가 PN 에도 있다).
#305 는 `needs-human` 라벨로 큐 6개 계산에서 뺐다.

**담당자 결정 (2026-12-18, 루틴 대화에서):** 1 — 인터페이스를 확장한다. 큐 82 의 범위를 다음으로 바꾼다.
- `include/protocol_adapter.h`: 선택 콜백 `void (*set_cycle_ms)(protocol_adapter_t *self, int cycle_ms);` (NULL 허용).
- `core/fb_api.c`: 세션을 만들 때 `init` 전에, 콜백이 있으면 유효 `cycle_ms` (런타임 루프와 같은 규칙: 1 미만이면 8) 로 부른다.
  코어에 프로토콜 분기를 넣지 않는다. 콜백이 없는 어댑터 (Modbus·SLMP·PN·CC-Link) 는 동작이 같아야 한다.
- `adapters/ethernetip/`: 콜백을 구현하고 `cfg.rpi_us = max(cycle_ms×1000, protocol_params.rpi_us)`, `rpi_us` 가 작으면 `LOG_WARN`.
- 완료 조건: 기존 (`test_adapter_min_rpi_follows_cycle_ms` 통과·표시 삭제, 대조군 그대로) + 콜백을 부르는 순서·값을 보는 코어 단위 테스트.
- 병합: `include/`·`core/` 변경이라 원래 SKILL 9단계 정책 병합 대상이 아니지만, 담당자가 이 PR 에 한해 검증 담당 병합을 허용했다
  (2026-12-18, 루틴 대화: "병합도 굳이 내가 할 필요는 없어 보여"). 9단계의 나머지 조건 (PASS, `Closes #305`, 로컬 CI, 범위) 은 그대로 본다.
  다른 인터페이스·코어 변경 PR 에는 적용하지 않는다.
- 같은 콜백을 PN 어댑터의 `cycle_us` 기본값에 쓰는 일은 이 이슈 범위 밖 (필요하면 별도 행).
#305 의 `needs-human` 라벨은 결정과 함께 뗐다.

## 큐 151 보강 — `docs/protocols/ethernetip.md` 의 Sockaddr 0x8001 서술 (#308 뒤 낡음)

`a860a72` 기준 (#308 "발견한 다른 문제" 1 을 읽어서 확인):
- `:898` — "Sockaddr Info 아이템(0x8000/0x8001)은 저장소가 생성도 해석도 하지 않는다". T11-6 뒤 요청의 0x8001 을 해석하고,
  #289 뒤 멀티캐스트 T→O 응답에 0x8001 을 넣는다.
- `:901` — 요청의 0x8001 을 "T→O 데이터를 이 IP/포트로 보내 달라" 로 설명. #308 뒤 P2P 는 `sin_port` 만 쓰고 주소는 Originator (OpENer 와 같음).
- `:1968` — 의사 코드 `slot.dst = originator_ip:2222 (Sockaddr 0x8001 있으면 그 값)`. 주소는 늘 Originator, 포트만 0x8001.

## 큐 86 (A20261018-3) 완료 표시

큐 채우기 중 확인: `A20261018-3` 의 `known_defect` 표시 3개는 #289 (큐 80, `5fae6a6`) 에서 지워졌고 오라클이 통과한다
(큐 80 비고의 삭제 허용). 큐 96 처럼 비고에 완료를 적고 이슈를 만들지 않는다.
