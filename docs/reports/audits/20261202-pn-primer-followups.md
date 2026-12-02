# 2026-12-02 — PN 입문서 후속 (#254 제안 선별)

- 영역: PROFINET 문서 (11단계 제안 선별)
- 출처: PR #254 (A20261008-4, 큐 68) "발견한 다른 문제" 1~9 (문서), 10 (코드·GSDML)
- 기준 커밋: `403cd88` (main). 서술 위치는 #254 head `c4a3cc6` 의 `docs/protocols/profinet.md` 줄번호다. #254 가 병합되면 그대로 맞는다.
- 판단: 1~9 검증 담당 (기본 모델, 코드 대조). 10 은 opus 하위 에이전트 판단을 검증 담당이 다시 확인 (아래 절).
- 큐 추가: 1~9 → 큐 146 (A20261202-1, 문서만). 10 → 아래 "10번" 절.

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
