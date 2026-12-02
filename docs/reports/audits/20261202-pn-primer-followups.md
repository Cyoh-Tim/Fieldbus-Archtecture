# 2026-12-02 — PN 입문서 후속 (#254 제안 선별)

- 영역: PROFINET 문서 (11단계 제안 선별)
- 출처: PR #254 (A20261008-4, 큐 68) "발견한 다른 문제" 1~9 (문서), 10 (코드·GSDML)
- 기준 커밋: `403cd88` (main). 서술 위치는 #254 head `c4a3cc6` 의 `docs/protocols/profinet.md` 줄번호다. #254 가 병합되면 그대로 맞는다.
- 판단: 1~9 검증 담당 (기본 모델, 코드 대조). 10 은 opus 하위 에이전트 판단을 검증 담당이 다시 확인 (아래 절).
- 큐 추가: 2개. 1~9 → 큐 146 (A20261202-1, 문서만). 10 → 큐 147 (A20261202-2, 코드, 오라클 `@known_defect` 2건).

## A20261202-1. PN 입문서에 남은 낡은 서술 9곳 (#254 목록 밖)

**문제:** 큐 68 (#254) 은 이슈 목록의 서술만 고쳤다. 같은 문서에 그 뒤 병합된 수정과 맞지 않는 서술이 더 있다.
코드와 대조해 확인한 것만 적는다.

| # | 위치 (#254 head 기준) | 지금 서술 | 지금 코드 | 근거 |
|---|---|---|---|---|
| 1 | 용어 사전 CycleCounter (`:334` 근처), 5.e (`:1433` 근처), 부록 D23 | 프레임마다 +1 | 협상 입력 주기가 `cfg.cycle_us` 이상이면 SCF×RR 씩 증가, 아니면 +1 | `pn_rt.c` `rt_cycle_step` |
| 2 | 6.5 (`:1688-1692` 근처), 4.4 수신 문장 (`:593-595` 근처) | 송신 IOPS 는 항상 `0x80`, IOCS 안 보냄, 수신은 payload+2 복사 | 송신은 `pack_input_csdu` 가 서브모듈별 IOPS·IOCS, 수신은 출력 목록이 있으면 `consume_output_csdu`. 인용 `pn_rt.c:79-88` 은 다른 코드를 가리킴 | `pn_rt.c` `pn_rt_on_frame`, `pack_input_csdu` |
| 3 | 5.d.4 (`:1210` 근처) | DataLength−1 만 읽고 오프셋 무시, 하네스 in_len=39 | 목록이 있으면 C_SDU 는 DataLength, 오프셋 사용 | `pack_input_csdu` |
| 4 | 부록 D10 (`:2309`), D15 (`:2314`) | 모든 RPC 응답의 PNIOStatus 가 길이 / Read 는 raw | Connect·Read 는 `ndr_res` 로 status 0, Read 에 `0x8009` 헤더 | `pn_rpc.c` `ndr_res`, `pn_record_read` |
| 5 | 부록 D13 (`:2312`), 11.4 (`:2285`) | ExpectedSubmodule 무시, ModuleDiff 없음 | Connect.res 에 ModuleDiff `0x8104` | `pn_rpc.c` `build_module_diff_body` |
| 6 | 부록 D20 (`:2319`) | RT 주기는 `cfg.cycle_us` 만 | 입력 CR 주기가 `cycle_us` 이상이면 그 주기 | `pn_rt.c` `rt_send_period_ns` |
| 7 | 5.b.6 (`:913-917` 근처), 11.4 (`:2288`) | `apply_os_ip` 는 선언만 | DCP Set·기동에서 `pn_os_apply_configured_ip` 호출 (기본값 0 이라 NIC 는 안 바뀜) | `pn_dcp.c`, `pn_stack.c` |
| 8 | 부록 D1 (`:2300`) | Get 에도 BlockInfo 가 없다 | Get 응답 블록에 BlockInfo `0000` | #254 5.b.7 캡처 `02 02 00 0c 00 00` |
| 9 | 7.3 (`:1790` 근처), 11.4 (`:2286`) | 알람은 더미 API 뿐, Alarm ACK 없음 | `pn_alarm_send_dummy` 가 `put_notification` 으로 RTA DATA 를 만들고 ACK 를 기다림 (진단 레코드·AlarmAck 블록 `0x8001` 은 미확인) | `pn_sec.c` `pn_alarm_send_dummy`, `pn_alarm_poll` |

**기대값과 출처:** 각 줄의 "지금 코드" 칸. 검증 담당이 함수 이름으로 코드를 대조했다 (기준 `403cd88`).

**수정 범위:** `docs/` 만 (`docs/protocols/profinet.md`). 코드·테스트·`tests/oracle/` 는 바꾸지 않는다.

**완료 조건:** 위 9줄을 지금 코드에 맞게 고치고, PR 설명에 줄마다 수정 전 → 수정 후와 근거 (함수 이름) 를 적는다.
코드가 이 표와 다르면 문서를 맞추지 말고 `[Claude 확인 요청]` 으로 묻는다. 9번의 AlarmAck 블록처럼 확인하지 않은 부분은 "확인하지 않음" 으로 적는다.
`local_ci.py` 전체 PASS.

## A20261202-2. GSDML 의 DAP subslot 1·Port 0x8001 을 꽂지 않는다 — GSDML 대로 구성한 Connect 에 ModuleDiff (NoSubmodule)

(#254 제안 10. 판단: opus 하위 에이전트 — 코드·git·p-net·Wireshark 를 읽음. 재현: 검증 담당이 오라클로 확인, 아래.)

**문제:** GSDML 은 slot 0 에 DAP subslot 1 (`DAP_VSM`, ident `0x00000001`), 인터페이스 `0x8000` (ident 2), Port `0x8001`
(`PortSubmoduleItem` 32769, ident 3) 을 정의한다. 스택의 플러그 표 `k_plugs` 에는 인터페이스 `0x8000` 과 IO slot 1 만 있다.
그래서 이 GSDML 로 구성한 컨트롤러 (TIA·CODESYS 가 GSDML 대로 ExpectedSubmodule 을 보냄) 의 Connect 에
ModuleDiffBlock (`0x8104`) 이 나가고, subslot 1 과 `0x8001` 이 NoSubmodule (SubmoduleState `0x9800`, IdentInfo 3) 으로 보고된다.
RTC1 입력의 두 서브모듈 IOPS 도 `0x00` (Bad) 이다. AR 은 맺어지고 slot 1 데이터 교환은 된다. 그러나 컨트롤러 쪽에서는
DAP·포트 서브모듈 "없음" 진단이 남을 가능성이 높다 (실기로는 확인하지 않음).

**근거 (기준 커밋 `403cd88`):**
- `stacks/profinet/src/pn_rpc.c` `k_plugs` (299-312 근처). 주석은 "DAP subslot 1 and port 0x8001 are not in the GSDML (T12-13), so they are not plugged."
- 같은 파일 `build_module_diff_body` (716 근처): 실장이 없으면 ident 0, `PN_SUBSTATE_NO`.
- `stacks/profinet/src/pn_rt.c` 입력 IOPS: `sub_matches()` 가 0 이면 `0x00`.
- GSDML `stacks/profinet/gsdml/GSDML-V2.35-Fieldbus-PN-Device.xml` `DAP_VSM` (58 근처), `IF1` (69 근처), `PORT1` (84 근처).
- 이력: `811b1dd` (T12-4, #90) 가 플러그 표와 주석을 넣을 때는 GSDML 에 DAP_VSM·포트가 없었다 (주석이 사실이었음).
  `5b759a3` (T5+T12-13, #106) 가 GSDML 에 셋을 추가했지만 플러그 표는 바꾸지 않았다. 설계 결정이 아니라 낡은 임시 근거다.
- 같은 낡은 근거: `tests/oracle/test_pn_oracle.py` `test_rtc1_frame_offsets_follow_iocr` 주석 ("그 서브모듈 ident 는 GSDML 에 아직 없어서 (T12-13)"),
  `tests/test_pn_t12_4.c` `k_exp_match` ("Only the plugged GSDML submodules").

**기대값과 출처:**
- p-net `include/pnet_api.h`: "The DAP module and submodules must be plugged by the application after the call to pnet_init."
  p-net `test/utils_for_testing.cpp` 는 DAP 1·`0x8000`·`0x8001` 을 꽂고 PrmEnd 에서 세 곳 IOPS 를 GOOD 로 둔다.
- p-net `src/device/pf_cmrpc.c`: 차이가 없으면 ModuleDiffBlock 을 넣지 않는다 (`if (nbr_diff_apis > 0)`).
  `src/device/pf_cmdev.c`: 실장이 없는 subslot 은 `PF_IDENT_INFO_NO`, ident 가 다르면 WRONG.
- Wireshark `packet-dcerpc-pn-io.c`: SubmoduleState IdentInfo 3 = "NoSubmodule (NO)".

**재현 (수정 전):** 오라클 `connect_pdu()` 기본 Connect (ExpectedSubmodule 이 GSDML 그대로) → Connect.res 에 `0x8104` 가 있고,
RTC1 C_SDU 의 IOPS @0 (DAP 1)·@2 (Port) 가 `0x00`. 이 PR 의 오라클 테스트 2건이 `--runxfail` 에서 실패한다 (PR 본문에 출력).

**수정 범위:** `stacks/profinet/`, `tests/`.
- `k_plugs` 에 slot 0 / subslot 1 / ident `0x00000001` 과 slot 0 / subslot `0x8001` / ident `0x00000003` 을 넣고 주석을 고친다.
- `tests/test_pn_t12_4.c` `k_exp_match` 를 DAP 세 서브모듈 포함으로 바꾼다. 오라클 `test_rtc1_frame_offsets_follow_iocr` 의 낡은 주석은 지워도 된다 (주석만).
- I&M 레코드가 slot/subslot 을 보지 않는 것 (`pn_record.c`) 은 이 항목 밖이다.

**완료 조건:**
1. 오라클 `test_connect_gsdml_expected_submodules_have_no_module_diff`·`test_rtc1_dap_submodule_iops_good` 통과 (`@known_defect("A20261202-2")` 두 줄 삭제).
2. `test_connect_response_module_diff_on_wrong_module` (slot 1 `0xDEADBEEF`) 는 그대로 통과하고, 그 ModuleDiff 에 slot 0 항목이 없다.
3. 포트 ident 를 일부러 틀리게 보낸 Connect 에서 subslot `0x8001` 이 SubmoduleState Wrong (IdentInfo 2) 인 단위 테스트.
4. 기존 T12-4 단위 테스트와 `local_ci.py` 전체 PASS.
5. 문서 (`docs/protocols/profinet.md` 11.4 등 플러그·ModuleDiff 서술) 는 같은 PR 에서 맞추거나 PR 설명에 후속으로 적는다.
