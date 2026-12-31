# 감사 라운드 — 새 문제 찾기

인수인계 문서(`../structure_handoff_20260930.md`)의 항목이 줄어들면, 검증 담당(Claude)의 일일 루틴이 하루에 영역 하나씩
감사해서 새 결함을 찾는다. 절차는 [`.claude/skills/verify-pr/SKILL.md`](../../../.claude/skills/verify-pr/SKILL.md) 11~14단계.

- 발견 ID: `A<YYYYMMDD>-<n>`. 보고서: 이 폴더의 `<YYYYMMDD>-<영역>.md`.
- 재현과 독립 근거(오라클 라이브러리 또는 사양 문서)가 둘 다 있는 것만 큐(`../work_queue.md`)에 올린다.
- 오라클로 판정할 수 있으면 `tests/oracle/` 에 `@known_defect("A<ID>", …)` 를 먼저 넣는다.
- 한 라운드에 큐 항목 최대 5개. 발견이 없어도 기록한다.

## 영역 순환

위에서부터 차례로 돌고, 끝나면 처음으로 돌아간다. 다음 라운드는 아래 기록의 마지막 영역 다음이다.

| 순서 | 영역 | 주로 볼 것 |
|---|---|---|
| 1 | Modbus 스택·어댑터 | 예외 코드, 경계 수량, 클라이언트 재연결, 주소·타입 변환 (pymodbus) |
| 2 | SLMP | 3E 프레임, 디바이스 코드, 비트/워드 단위, 엔드 코드 (pymcprotocol) |
| 3 | EtherNet/IP 스택 | Encapsulation, CM Forward Open/Close, Class 1, 표준 객체 (pycomm3, scapy enipTCP) |
| 4 | EtherNet/IP 어댑터·Originator | 포인트 변환, 태그 서비스, 설정 파싱 |
| 5 | PROFINET DCP·LLDP·SNMP | 블록 형식, Set 규칙, TLV (scapy pnio_dcp, lldp, snmp) |
| 6 | PROFINET RPC·레코드 | NDR, Connect/Control/Read/Write, 에러 PNIOStatus (scapy pnio_rpc, dcerpc) |
| 7 | PROFINET RT·알람 | RTC1 프레임, 주기, DataStatus, RTA (scapy pnio) |
| 8 | 코어 | fb_api, config_loader, 사이클 루프, 스케일·바이트 순서 규칙 (CLAUDE.md 경계) |
| 9 | 보안 | EIP·PN 자체 보안 경로, 입력 검증, 자원 한도 |
| 10 | fuzz 장시간 | 각 하니스 10분 + sanitizer 재현 |

## 기록

| 날짜 | 영역 | 보고서 | 큐 추가 | 비고 |
|---|---|---|---|---|
| 2026-09-30 | (시작) | — | — | 인수인계 T 항목 58개가 큐에 있음. 감사는 큐 여유가 10개 미만이 되거나 일요일에 시작 |
| 2026-10-02 | PROFINET RPC·레코드 (11단계 제안 선별) | [20261002-pn-rpc-reject.md](20261002-pn-rpc-reject.md) | 59 (A20261002-1) | PR #74 제안. 다른 컨트롤러 Connect 거부 PNIOStatus. 보안 실패·블록 파싱 경로는 "확인 필요" |
| 2026-10-03 | 코어 (11단계 제안 선별) | [20261003-core-scaled-decode.md](20261003-core-scaled-decode.md) | 60 (A20261003-1) | PR #80 제안. scale 이 있는 uint32/int32 읽기가 float32 비트를 정수로 해석 |
| 2026-10-03 | PROFINET DCP·LLDP·SNMP (11단계 제안 선별) | [20261003-pn-dcp-get.md](20261003-pn-dcp-get.md) | 61 (A20261003-2) | PR #81 제안. DCP Get 이 요청과 무관하게 Identify 블록 전체를 돌려주고 NegRes 블록이 없음 |
| 2026-10-04 | PROFINET RPC·레코드 (11단계 제안 선별) | [20261004-pn-im0.md](20261004-pn-im0.md) | 62 (A20261004-1) | PR #86 제안. I&M0 OrderID 끝 NUL. Write 길이 초과·CTT fallback 은 "확인 필요" |
| 2026-10-04 | Modbus 스택·어댑터 (12단계 일요일 감사, opus) | [20261004-modbus.md](20261004-modbus.md) | 63–65 (A20261004-2, -3, -4) | 클라이언트 응답 검증(Byte Count·Unit)과 실패 쓰기 미러. 서버 경로는 결함 없음. 쓰기 에코·BCD·다중 coil 매핑은 "확인 필요" |
| 2026-10-05 | PROFINET RPC·레코드 (PR 검증 중 오라클 반론, opus + fable) | [20261005-pn-oracle-connect.md](20261005-pn-oracle-connect.md) | — (큐 10·11 비고) | 오라클 Connect ExpectedSubmodule NO_IO DataDescription·ARServerBlock 조건 정정, T12-5 ApplicationReady 목적지 정정 |
| 2026-10-07 | PROFINET RPC·레코드 (PR #96 검증 중, opus) | [20261007-pn-tag-header.md](20261007-pn-tag-header.md) | 66 (A20261007-1) | Connect 태그 헤더 미검증. 송신 태그·CTT VLAN 은 PR #96 에서 처리 |
| 2026-10-07 | 랩 상호운용 (veth, EIPScanner·scapy 컨트롤러) | [20261007-lab.md](20261007-lab.md) | 67 (A20261007-2) | PN 장치 MAC 고정값. T11-1·T11-6·T12-8·T4 의 랩 증거. ApplicationReady 34964 는 실제 경로에서도 맞음 |
| 2026-10-08 | PROFINET 문서 (11단계 제안 선별) | — | 68 (A20261008-4) | #96 "발견한 다른 문제"·#101: 입문서가 T12-4~T12-8 이후 동작(태그, C_SDU 36, DataStatus 0x35)과 어긋남. 문서만 |
| 2026-10-08 | 코어 + Modbus·SLMP 구동 모델 (담당자 지시) | [20261008-drive-model.md](20261008-drive-model.md) | 74–76 (A20261008-1, -2, -3) | Modbus/SLMP 는 요청-응답형이라 사이클 기반 지양 (design.md 1장 5항). 서버 응답이 cycle_ms 에 묶임(1000ms 에서 863ms). 클라이언트 동기 트랜잭션은 "확인 필요". 2026-10-12 담당자 결정으로 재번호 없이 큐 끝에 두고 이슈는 우선 생성 (원 PR #105) |
| 2026-10-09 | PROFINET RPC (오라클 반론, 루틴 발견 + fable 동의) | [20261009-pnio-errorcode2.md](20261009-pnio-errorcode2.md) | — (큐 16·66 비고) | T5 주기 미달 `DB 81 02 0E`→`0B`, 알람 Low 태그 `04 12`→`04 0C` (10진 서수). 인수인계 T5 의 0x0D/0x0E 오류 |
| 2026-10-11 | EtherNet/IP 어댑터 (EDS) · 문서 (11단계 제안 선별) | [20261011-eip-eds-docs.md](20261011-eip-eds-docs.md) | 69–70 (A20261011-1, -2) | #111·#106 제안. EDS Param1 링크 경로 `6,0`. 병합 뒤 문서 지연(EIP EDS·minor_rev, CTT rpc_connect, SLMP 비트 형식). PN GSDML 서술은 큐 68 비고 |
| 2026-10-11 | SLMP 스택·어댑터 (12단계 일요일 감사, opus) | [20261011-slmp.md](20261011-slmp.md) | 71–73 (A20261011-3, -4, -5) | 클라이언트 로컬 맵 용량 밖 주소(스택 쓰기 미송신, 어댑터 FB_ERR_IO), 서버 비트 7168 점. 실패 쓰기 미러는 결함 없음. 감시 타이머 = 소켓 타임아웃, 길이 불일치 C061 등은 "확인 필요" |
| 2026-10-12 | SLMP 클라이언트 · EtherNet/IP CM (담당자 요청으로 "확인 필요" 재조사, opus ×2) | [20261012-pending-items.md](20261012-pending-items.md) | 77–78 (A20261012-1, -2) | 감시 타이머와 같은 응답 대기(만료 이상 응답 유실), 다른 IP 의 Forward Close 가 연결을 닫음. 중복 FO 검사 순서·FC 경로 0x0316 은 결함 아님/선택 |
| 2026-10-13 | EtherNet/IP 스택 (PR #121 검증 중 랩, 루틴) | [20261013-eip-udp-broadcast.md](20261013-eip-udp-broadcast.md) | 79 (A20261013-1) | bind_ip 유니캐스트 시 브로드캐스트 ListIdentity 무응답 (EIPScanner DiscoveryManager 로 재현). Max Response Delay 는 "확인 필요" |
| 2026-10-15 | EtherNet/IP 스택 (11단계 제안 선별) | [20261015-eip-cm-respcap.md](20261015-eip-cm-respcap.md) | 81 (A20261015-1) | #124 제안. FO 성공 응답 버퍼 검사 26 vs 30 (ASan 재현). PN 랩 O→T 송신을 별도 프로세스로 (하네스 GIL 지연 제거) |
| 2026-10-17 | EtherNet/IP 어댑터·스택 (11단계 제안 선별, #126 검증) | [20261017-eip-rpi-t2o-sockaddr.md](20261017-eip-rpi-t2o-sockaddr.md) | 82 (A20261017-1), 83 (A20261017-2) | #131 제안 1: 어댑터 최소 RPI 가 `cycle_ms` 를 안 봄. #126 검증: P2P T→O Sockaddr 의 sin_addr 을 목적지로 씀 (OpENer 는 포트만). T11-6 랩 표시 삭제 |
| 2026-10-18 | EtherNet/IP 스택 (12단계 일요일 감사, opus) | [20261018-eip-stack.md](20261018-eip-stack.md) | 84–89 (A20261018-1 ~ -6) | 지난 라운드 뒤 병합된 T11-1~T11-7·T5 사후 리뷰. O→T 길이 불일치 부분 적용, 순번 없는 연결 크기 수락, FO 경로 위치 미검사, Assembly Set 길이, 미지원 서비스 0x05. 확인 필요 6건 중 Null FO 는 담당자 결정(10-19)으로 A20261018-6 (큐 89). #135 제안 4 메모 |
| 2026-10-19 | SLMP 스택·어댑터 (11단계 제안 선별, #138 검증) | [20261019-slmp-head-range.md](20261019-slmp-head-range.md) | 90 (A20261019-1) | #138 제안 1: 선두 번호 3바이트 초과를 잘라 보냄 (pymcprotocol 재현). #138 회귀(`device_code B` + `start B1` → 0xB1) 방지 오라클 추가 |
| 2026-10-20 | SLMP 예제·랩 하네스 (11단계 제안 선별) | [20261020-slmp-example-overlap.md](20261020-slmp-example-overlap.md) | 91 (A20261020-1) | #140: 예제 config 바코드 문자열이 온도 D110 과 겹침 (config 정적 오라클) |
| 2026-10-25 | EtherNet/IP 어댑터·Originator (12단계 일요일 감사, opus) | [20261025-eip-adapter-originator.md](20261025-eip-adapter-originator.md) | 94–98 (A20261025-1 ~ -5) | SIGPIPE 원격 DoS, Originator 늦은 응답·재연결·connect 타임아웃, 포인트 기본 크기. 확인 필요 7건 |
| 2026-10-25 | PROFINET 알람·LLDP (11단계, #153·#155 검증) | [20261025-pn-alarm-followups.md](20261025-pn-alarm-followups.md) | 93 (A20261025-6) | AlarmCR 범위 미검사 (p-net 대조). LLDP Port ID·필수 TLV 오라클 보강 (T12-11). 확인 필요 4건 |
| 2026-10-28 | EtherNet/IP 스택 (11단계 제안 선별, #164 검증) | [20261028-eip-partial-send.md](20261028-eip-partial-send.md) | 99 (A20261028-1) | #164 제안: nonblocking TCP·TLS 응답의 짧은 send·EAGAIN 을 버림 → 응답 유실·잘린 프레임 (오라클 재현). OpENer 대조 |
| 2026-10-29 | PROFINET DCP·CL-RPC (0-1단계 #167 답, #161 검증) | [20261029-pn-dcp-ar-epm.md](20261029-pn-dcp-ar-epm.md) | 없음 (큐 35·36 기준 변경) | 오라클 정정: AR 중 이름 Set 은 기본 수락+AR abort (bit 27 일 때만 거부), ResetToFactory 공장값·AR 중 abort. EPM 응답 오라클을 scapy 디코드로 강화. p-net·Wireshark 대조, opus 2차 의견 |
| 2026-11-01 | PROFINET DCP·LLDP·SNMP (12단계 일요일 감사, opus) | [20261101-pn-dcp-lldp-snmp.md](20261101-pn-dcp-lldp-snmp.md) | 100–104 (A20261101-1 ~ -5) | DCP Set IP suite 유효성, 이름 없는 LLDP Chassis ID, 이름·IP 지우기, DeviceOptions, Hello 목적지. 확인 필요 6건 (Identify 복합 필터, SNMP 는 T12-19 로) |
| 2026-11-03 | PROFINET SNMP·LLDP CC-B 범위 (담당자 결정, 루틴) | [20261103-pn-snmp-lldp-ccb.md](20261103-pn-snmp-lldp-ccb.md) | 105–108 (A20261103-1 ~ -4) | 담당자 결정 4건 기록 (보안 문구, DCP BlockError 0x06, SNMP·LLDP CC-B 범위, SNMP CI 퍼저). GetBulk, MIB-II system, LLDP-MIB 로컬, LLDP 수신 |
| 2026-11-08 | PROFINET RPC·레코드 (12단계 일요일 감사, opus) | [20261108-pn-rpc-records.md](20261108-pn-rpc-records.md) | 110–113 (A20261108-1 ~ -4) | #161·#170·#174·#180·#184 사후 리뷰. Read Implicit 무응답, I&M Write 접근·길이 규칙, ControlCommand 미검사, AR UUID unknown 응답. 확인 필요 7건 (AR 없는 opnum 2 Read 등 보안 결정 G4 와 겹침) |
| 2026-11-09 | EtherNet/IP 스택 (11단계 제안 선별, #190·#192 검증) | [20261109-eip-t11-9-10-followups.md](20261109-eip-t11-9-10-followups.md) | 114–117 (A20261109-1 ~ -4) | 읽기 전용 속성 Set 0x05→0x0E (OpENer), 거부 RegisterSession 이 세션 표시를 지움, Protection Mode attr 19·클래스 속성·attr 5 (낮음), 문서. 확인 필요 2건 |
| 2026-11-10 | EtherNet/IP 보안 객체 (0-1단계 #186 답, 11단계 #195 선별) | [20261110-eip-security-object-0x5e.md](20261110-eip-security-object-0x5e.md) | 118 (A20261110-1), 117 비고 | 자체 프로파일이 표준 클래스 0x5E 로 비표준 속성을 노출 (Wireshark 대조). #195 문서 후보는 큐 117 에 |
| 2026-11-10 | 담당자 결정 (릴리스 게이트, PN 거부 동작) | [20261110-owner-decisions.md](20261110-owner-decisions.md) | 119–120 (A20261110-2, -3), 게이트 절 | v0.2.0 = 게이트 16행 (치명·높음·보안·조용한 데이터 오류·잘못된 주장). AR 없는 opnum 2 Read 는 Read Implicit 뒤 거부. 거부는 무응답 대신 에러 PNIOStatus |
| 2026-11-12 | EtherNet/IP 스택 (11단계 제안 선별, #201 검증) | [20261112-eip-t11-13-followups.md](20261112-eip-t11-13-followups.md) | 121–123 (A20261112-1 ~ -3), 게이트 1행 | HMAC 재료 572 바이트 절단 → 꼬리 변조 수락 (하네스 재현, 게이트 b), LLDP subtype 없음 (scapy), TLS 수신 8192 |
| 2026-11-13 | 테스트 기반·SLMP 문서 (#204 검증·선별) | [20261113-eip-test-port-flake-slmp-docs.md](20261113-eip-test-port-flake-slmp-docs.md) | 124–125 (A20261113-1, -2) | EIP 단위 테스트 포트 예약 경합 (로컬 CI 1회 실패), SLMP 문서 T10-5 반영 |
| 2026-11-14 | SLMP 스택 (11단계 제안 선별, #208 검증) | [20261114-slmp-word-range-overflow.md](20261114-slmp-word-range-overflow.md) | 126 (A20261114-1), 71 비고 | 워드 슬롯 범위 검사 32비트 넘침 → 맵 밖 memcpy (ASan 재현, API·config 경로). 클라이언트 캐시 비트 번호 해석은 큐 71 에 |
| 2026-11-15 | PROFINET RT·알람 (12단계 일요일 감사, opus) | [20261115-pn-rt-alarm.md](20261115-pn-rt-alarm.md) | 127–131 (A20261115-1 ~ -5), 게이트 2행 | O→T 수신 검사 없음 (DataValid·CycleCounter·송신 MAC·TransferStatus·길이), 컨트롤러 ERR-RTA 무시, 중복 DATA-RTA 재ACK 없음, 알람 송신자 미검사. 오라클 DUT mock_send 반환값 정정. 확인 필요 5건 |
| 2026-11-15 | Modbus 스택 (11단계 제안 선별, #211 검증) | [20261115-modbus-client-nodelay.md](20261115-modbus-client-nodelay.md) | 132 (A20261115-6) | 클라이언트 소켓 TCP_NODELAY 없음 (낮음) |
| 2026-11-16 | Modbus 스택 (11단계 제안 선별, #214 검증) | [20261116-modbus-client-send-eagain.md](20261116-modbus-client-send-eagain.md) | 133 (A20261116-1) | 클라이언트 요청 송신 EAGAIN 에 연결을 버림 (낮음) |
| 2026-11-16 | 담당자 결정 (T6 병합 범위, 테스트 라벨) | [20261116-owner-decisions.md](20261116-owner-decisions.md) | 큐 56 비고 | T6 은 이슈 범위 안이면 병합. 자동 등록 테스트에 `timing` 라벨 (`test_mb_t9_7` → `_timing`). 프로토콜 라벨은 mock-flow 와 충돌해 보류 |
| 2026-11-21 | 담당자 결정 (T7 사이클 경고) | [20261121-owner-decisions.md](20261121-owner-decisions.md) | 큐 57 비고 | 경고를 마감 놓침 (사이클마다) 과 지터 (100µs 유지, `fb_health` 누적 + 1초 요약) 로 나눈다 (D안) |
| 2026-11-21 | 주기 지터 측정 절차 (담당자 결정) | [20261121-cycle-jitter-procedure.md](20261121-cycle-jitter-procedure.md) | 큐 135 | PREEMPT_RT 없는 A코어 판단을 다시 돌릴 수 있게: 부하 6종 × 1~2시간, wire 프레임 간격 분포, 판정선 (상호운용 필수·100µs 회귀 감지선) |
| 2026-11-22 | 코어 (일요일 감사, opus) | [20261122-core.md](20261122-core.md) | 136–141 (A20261122-1 ~ -6) | uint64/int64 double 경유 값 변형, 포인트 256개·이름 63자 무음 절단, bind 실패 FB_ERR_PERM, fb_reload 로그 레이스(TSan), cycle_ms 검증 없음. 제안 1건(스키마 `cycle_warn_us`), 문서 제안은 큐 70 비고 |
| 2026-11-22 | 담당자 결정 (큐 137·140) | [20261122-owner-decisions.md](20261122-owner-decisions.md) | 큐 137·140 비고 | "문제 없는 방향으로": 포인트 256개 초과는 동적 배열로 받음, 잘못된 `cycle_ms` 는 경고 후 8 |
| 2026-11-25 | PN DCP Get 후속 (11단계 제안 선별) | [20261125-pn-dcp-get-followups.md](20261125-pn-dcp-get-followups.md) | 142 (A20261125-1), 큐 68 비고 | #238 제안. CTT `dcp_get` 의 Identify 형식 Get 요청과 스택의 All selector 확장 (p-net 은 skip) 을 함께 정리 |
| 2026-11-28 | 오라클 정정 (Modbus) | [20261128-oracle-mb-failed-write-race.md](20261128-oracle-mb-failed-write-race.md) | 없음 | #247 확인 요청. A20261004-4 오라클 테스트가 사이클 스레드와 경쟁해 부하 시 우연 통과(XPASS) — `START` 제거, 판정 그대로 |
| 2026-11-29 | 보안 EIP·PN (일요일 감사, opus) | [20261129-security.md](20261129-security.md) | 143–145 (A20261129-1 ~ -3) | DCP Get/Set 멀티캐스트 목적지 수락 (서명 Set 재전송 포함), EIP poll 예산 0번 슬롯 고정으로 유휴 연결이 나머지를 굶김, PN RPC 출발지 0.0.0.0 소유자 검사 생략. HMAC 상수 시간 비교 확인 |
| 2026-12-02 | PN 입문서 후속 (11단계 제안 선별) | [20261202-pn-primer-followups.md](20261202-pn-primer-followups.md) | 146–147 (A20261202-1, -2) | #254 제안. 입문서 낡은 서술 9곳 (문서), GSDML 의 DAP subslot 1·Port 0x8001 미장착으로 ModuleDiff NoSubmodule (opus 판단, 오라클 known_defect 2건) |
| 2026-12-03 | EIP 입문서 후속 (11단계 제안 선별) | [20261203-eip-primer-followups.md](20261203-eip-primer-followups.md) | 148 (A20261203-1) | #261 제안. `docs/protocols/ethernetip.md` 낡은 서술 7곳 (문서만) |
| 2026-12-06 | fuzz 장시간 캠페인 (일요일 감사, opus) + #269 제안 | [20261206-fuzz.md](20261206-fuzz.md) | 149 (A20261206-1, 문서) | 7개 하니스 × 600초 발견 없음. CI 제안: fuzz job `UBSAN_OPTIONS` 누락 (UB 가 나도 PASS), weekly 에 `fuzz_pn_snmp` 없음. 확인 필요: 패킷당 로그 속도 제한 없음, Modbus 예외 응답 `resp[8]` |
| 2026-12-07 | 제안 선별 (11단계): EIP LLDP TTL 오버플로 + #272·#275 문서 | [20261207-proposals.md](20261207-proposals.md) | 150–151 (A20261207-1, -2) | #274 제안: `eip_lldp.c:74` signed overflow UB 재현, 곱 65535 초과 시 TTL 잘림, `fuzz` job 확률적 FAIL 원인. #272·#275 발견: 입문서 낡은 서술 4곳 (문서) |
| 2026-12-09 | 큐 80 (T11-5 후속) 담당자 결정과 선행 오라클 | [20261209-q80-decisions.md](20261209-q80-decisions.md) | 80 (비고·오라클 표시 갱신) | #278 확인 요청 → 담당자 결정. 선행 오라클 `T11-5 후속` ×10 (main 에서 모두 FAIL 확인), 큐 86 표시 함께 삭제 허용 |
| 2026-12-12 | 제안 선별 (11단계): #290 퍼저 하니스 | [20261212-proposals.md](20261212-proposals.md) | 152 (A20261212-1, 낮음) | #290 발견: `fuzz_pn_eth` O→T 주입 CycleCounter 고정 1 → #290 뒤 O→T 소비 경로 커버리지 소실 |
| 2026-12-13 | Modbus 스택·어댑터 (일요일 감사, opus) + #293 제안 | [20261213-modbus.md](20261213-modbus.md) | 153–158 (A20261213-1..6) | 서버 CPU 바쁜 루프 (#269 회귀), 클라이언트 주소 10000 이상·응답 대기·unit_id·쓰기 응답 길이, SLMP 비트필드 바이트 위치. 오라클 known_defect 9개 (`test_modbus_audit_20261213.py`) |
| 2026-12-14 | 제안 선별 (11단계): #296 | [20261214-proposals.md](20261214-proposals.md) | 159 (A20261214-1, 문서), 큐 126 비고 | SLMP 비트 경로 `head + quantity` 넘침 재현 (ASan SEGV) → 큐 126 에 붙임. 입문서 옛 비트 상한 3곳 |
| 2026-12-15 | 제안 선별 (11단계): #299 + #289 문서 후속 | [20261215-proposals.md](20261215-proposals.md) | 없음 (큐 151·159 비고) | EIP 입문서의 경로·연결 종류 서술 (#289 뒤), SLMP 입문서의 사이클 구동 서술 (#299 뒤) 위치 |
| 2026-12-16 | 제안 선별 (11단계): #303 | [20261216-proposals.md](20261216-proposals.md) | 160 (A20261216-1), 큐 159 비고 | SLMP 클라이언트 응답 조각마다 대기 재시작 재현 (5 s 대기에 9 s 성공). 입문서 `timeout_ms` 설명 2곳 |
| 2026-12-18 | 확인 요청 답 (#305) + 제안 선별 (11단계): #308 | [20261218-proposals.md](20261218-proposals.md) | 없음 (큐 82 범위 확대·검증 담당 병합 허용 — 담당자 결정, 큐 151 비고) | A20261017-1 보고서 전제 오류 정정 (어댑터에 `cycle_ms` 경로 없음 → `protocol_adapter.h` 선택 콜백). EIP 입문서 Sockaddr 0x8001 서술 3곳 |
| 2026-12-19 | 제안 선별 (11단계): #312 | [20261219-proposals.md](20261219-proposals.md) | 없음 (큐 151 비고) | EIP 입문서의 Class 1 연결 크기 서술 (#312 뒤 순번 2바이트 필수) 5곳 |
| 2026-12-20 | SLMP 스택·어댑터 (일요일 감사, opus) + #314 제안 | [20261220-slmp.md](20261220-slmp.md), [20261220-proposals.md](20261220-proposals.md) | 161–163 (A20261220-1..3), 큐 151 비고 | 음수 `map_bits` 로 비트 슬롯 0 워드 → 힙 밖 접근 (ASan), 클라이언트 헤더 필드 범위 밖 값 절단, PN 최소 주기가 `cycle_ms` 무시 |
| 2026-12-21 | 제안 선별 (11단계): #317 | [20261221-proposals.md](20261221-proposals.md) | 없음 (큐 151 비고) | EIP 문서 0x5E·Port attr 1 서술. Message Router stub 은 기존 D24 |
| 2026-12-22 | 큐 25 (T3) 완료 조건 재검토 + 실행 빈도 결정 기록 | [20261222-t3-review.md](20261222-t3-review.md) | 없음 (큐 25 완료, 운영 규칙) | SLMP 클라이언트 fail-fast·백오프 측정 (사이클 = 응답 대기 1회분), 회귀 오라클 추가. 하루 2회 운영 (게이트 기간) |
| 2026-12-26 | #332 검증 중 발견 (EIP 보안) | [20261226-eip-hmac-fail-open.md](20261226-eip-hmac-fail-open.md) | 164 (A20261226-1, 낮음) | HMAC 계산 실패를 무시하고 비교 (할당 실패 주입 시 틀린 MAC 수락). #330 의 재연결 2 s 막힘은 결함 아님으로 정리 |
| 2026-12-27 | #335 검증 중 발견 (EIP 보안) | [20261227-eip-tls-error-queue.md](20261227-eip-tls-error-queue.md) | 165 (A20261227-1, 게이트) | OpenSSL 오류 큐를 비우지 않아 한 TLS 접속의 실패가 다른 접속을 끊음. TLS 오라클 (`openssl s_client`) 처음 추가 |
| 2026-12-27 | EtherNet/IP 스택 (일요일 감사, opus) | [20261227-eip-stack.md](20261227-eip-stack.md) | 166–170 (A20261227-2..6, 166·167 게이트) | TCP 연결 하나의 poll 독점, 길이 0 UDP 의 O→T 지연, 멀티캐스트 송신 NIC, 구성 데이터 덮어쓰기, TLS `bind_ip` 무시. 다음 라운드 후보 6건 기록 |
| 2026-12-28 | 릴리스 전 풀 점검 (담당자 요청, opus 2회) | [20261228-release-check.md](20261228-release-check.md) | 171–175 (A20261228-1..5, 모두 게이트), 97·136·153·158 게이트 추가 | PN 수신 상한으로 AR 끊김, Modbus 주소 절단·실패를 `FB_OK` 로, 서버 연결 독점, 앱 API 기아. 태그는 v0.3.0 (담당자 결정). 다음 라운드 후보 6건 |
| 2026-12-30 | PROFINET 어댑터 (#343 후속, 담당자 결정) | [20261230-pn-point-length.md](20261230-pn-point-length.md) | 176–177 (A20261230-1, -2, 176 게이트) | `length` 를 생략한 숫자 포인트 1바이트 절단 (EIP 큐 97 의 짝). Modbus·SLMP 는 정상. 큐 136·175 병합 위임, 큐 170 완료 기록 |
