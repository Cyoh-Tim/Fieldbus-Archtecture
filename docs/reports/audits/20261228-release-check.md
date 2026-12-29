# 2026-12-28 — 릴리스 전 풀 점검 (담당자 요청)

- 기준 커밋: `main` `5e64f52`. 새 오라클은 `44c6d20` 에서 다시 확인했다.
- 판단: Modbus·SLMP·코어와 PROFINET 은 opus 하위 에이전트 2개가 찾고 검증 담당이 자체 하네스로 다시 재현했다. EtherNet/IP 는 전날 감사
  ([20261227-eip-stack.md](20261227-eip-stack.md)). 자동 점검·설정·문서·패키징은 검증 담당.
- 결과: 새 항목 5개 (A20261228-1 ~ -5 → 큐 171–175). 담당자 결정으로 게이트에 9행 추가.

## 담당자 결정 (2026-12-28)

1. 새로 찾은 문제를 모두 고친 뒤 릴리스한다. 게이트 추가: 새 항목 171–175 와 기존 큐 97, 136, 153, 158.
2. **버전은 v0.3.0.** `v0.2.0` 태그·GitHub 릴리스는 2026-09-29 에 이미 만들어졌다 (`93ce7ec`, 보안 수정 G1–G9). 그 뒤 `main` 에 100개 넘는 커밋이 쌓였다.
   `work_queue.md` 의 "v0.2.0 릴리스 게이트" 절 이름은 다른 문서가 참조하므로 그대로 두고, 태그 이름만 v0.3.0 으로 읽는다.
3. 앞으로 비슷하게 심각한 문제가 나오면 게이트에 자동으로 더하지 않고 담당자에게 먼저 묻는다.

## 점검 결과 요약

| 점검 | 결과 |
|---|---|
| 로컬 CI 10개 job | 통과 |
| fuzz 7종 × 15분 | 약 9.2억 회, 크래시·sanitizer 위반 0. `fuzz_pn_eth` 는 큐 152 때문에 O→T 소비 경로에 거의 닿지 않는다 |
| EIPScanner·PROFINET 랩 | 11 passed / 1 xfailed (큐 79) |
| TSan | 데몬 3개 프로토콜 경고 0. 단위 테스트 4개의 경고는 테스트의 종료 플래그 (제품 코드 아님) |
| 45초 부하 (2 ms 주기) | RSS·fd 증가 없음 (Modbus, SLMP, EIP) |
| 예제 config 13개 | 스키마 통과. 12개 정상 기동, `example.slmp.json` 은 PLC 가 없으면 데몬이 종료 (아래 후보 5) |
| 앱 API | 호환 (MINOR 0 → 1, 구조체 크기 같음) |
| 버전 표기 | `VERSION`·CMake·README 가 모두 0.1.0 |
| `CHANGELOG.md` | 2026-09-28 이후 내용 없음. 기존 설정에 영향을 주는 변경 (SLMP `layout` 기본값 melsec 등) 도 빠짐 |
| `cmake --install` | `fb_api.h` 하나만 설치. 데몬·라이브러리·예제 config 없음 |
| 라이선스 | 없음 |

버전·CHANGELOG·설치는 13단계 자체 PR 범위 밖이라 담당자가 병합하는 별도 PR 로 올린다.

오라클: `tests/oracle/test_release_check_20261228.py` — known_defect 9개, 대조군 3개. `main` 에서 `--runxfail` 9 failed / 3 passed, 5건을 임시로 고친
시험 빌드에서 12 passed (2회). `-1` 은 root 와 netns 가 필요하고 권한이 없으면 건너뛴다.

## A20261228-1. PROFINET: 무관한 프레임이 많으면 O→T 가 밀려 AR 이 끊긴다

**문제:** 이더넷 소켓이 모든 EtherType 을 받고, `pn_stack_poll` 은 한 번에 16 프레임만 꺼낸다. `cycle_ms` 8 이면 초당 2000 프레임이 한계다. 그보다
많으면 컨트롤러의 O→T 가 소켓 큐에서 밀리거나 버려지고, data-hold 가 끝나 AR 이 끊긴다. 공격이 아니어도 생긴다: 장치 자신이 같은 NIC 로 TCP 를
40 Mbit/s 로 받기만 해도 끊긴다. RPC (`pn_rpc_poll`) 도 poll 마다 데이터그램 1개만 처리해, 초당 400개의 쓰레기로 새 Connect 를 막을 수 있다.

**근거 (파일:함수):** `stacks/profinet/src/pn_stack.c` `pn_stack_poll` (`for (int i = 0; i < 16; i++)`), `stacks/profinet/src/pn_eth.c` 의
`socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))`, `stacks/profinet/src/pn_rpc.c` `pn_rpc_poll` (`recvfrom` 1회).

**재현:** `…::test_unrelated_traffic_does_not_drop_ar` (`--runxfail`).

```
무관한 프레임 500/s:   장치 RTC1 51개/0.8 s (정상 약 50)
무관한 프레임 20000/s: 장치 RTC1 0개/0.8 s — AR 끊김
```

제품 데몬, data-hold 48 ms (`multiproto_daemon`, `cycle_ms` 8):

| 트래픽 | 장치 RTC1 (정상 251/4 s) |
|---|---|
| 없음, 브로드캐스트 1000/s | 251 (정상) |
| 브로드캐스트 5000/s | 15 → `AR aborted: RT data-hold timer expired` |
| 장치의 TCP 수신 40 Mbit/s | 5 → 같은 abort |
| 브로드캐스트 5000/s, `cycle_ms` 1 | 251 (정상 — poll 당 상한이 원인) |

**기대값과 출처:** 독립 구현 p-net `src/ports/linux/pnal_eth.c` 는 전용 스레드에서 상한 없이 `recv` 하고, 여러 포트 구성에서는 PROFINET EtherType 만 받는다
(`src/common/pf_eth.c`). 무관한 트래픽이 RT 수신 예산을 쓰지 않는다.

**수정 범위:** `stacks/profinet/`, `tests/`. 커널에서 PROFINET (0x8892, 802.1Q 태그 포함) 과 LLDP (0x88CC) 만 받도록 거르고 (`SO_ATTACH_FILTER` 또는
EtherType 별 소켓), 자기가 보낸 프레임 (`PACKET_OUTGOING`) 도 뺀다. poll 당 상한은 PROFINET 프레임 폭주에서도 poll 이 끝나도록 두되 훨씬 크게 한다.
RPC·SNMP 도 poll 마다 여러 데이터그램을 처리한다 (상한 있음).

**완료 조건:** 위 테스트 2개 통과 (`A20261228-1` 표시 삭제), 기존 PN 오라클·랩 그대로. 단위 테스트로 RPC 쓰레기 데이터그램 뒤의 Connect 가 같은 poll 에서
처리됨을 보인다. 8 ms 사이클 지터가 나빠지지 않는다.

## A20261228-2. Modbus: 시작 주소를 16비트로 잘라 다른 레지스터를 읽고 쓴다

**문제:** 65535 를 넘거나 음수인 주소를 에러 없이 잘라 다른 레지스터로 요청한다. 쓰기도 성공으로 끝난다. 6자리 참조 번호 (`440001` = PDU 40000) 는
입문서 4.2 가 설명하는 정상 표기라 설정 실수가 아니어도 생긴다. 게이트의 큐 90 (SLMP 선두 번호 절단) 과 같은 유형이다.

**근거 (파일:함수):** `adapters/modbus/modbus_adapter.c` `normalize_start` 가 `uint16_t` 를 돌려준다. 호출한 쪽의 `abs_addr > 0xFFFF` 검사는 이미 잘린 값을 본다.

**재현:** `…::test_modbus_client_never_uses_truncated_address` (`--runxfail`). 가짜 PLC 가 받은 PDU 주소:

```
start=440001             → 6784   (기대 40000 또는 fb_open 거부)
zero_based start=65636   → 100    (기대 거부)
zero_based start=-5      → 0      (기대 거부)
```

**기대값과 출처:** Modbus Application Protocol V1.1b3 4.4 — PDU 주소는 0..65535. 입문서 `docs/protocols/modbus.md` 4.2 — 6자리 확장 참조 번호.

**수정 범위:** `adapters/modbus/`, `tests/`. 32비트로 계산하고, 6자리 참조 번호 (`400001`·`300001`·`100001` 부터) 를 5자리와 같은 규칙으로 푼다.
결과가 0..65535 밖이면 포인트 이름과 값을 적은 `LOG_ERROR` 와 함께 init 을 실패시킨다. `protocol_params.port` 도 1..65535 밖이면 거부한다.
5자리로 65536 이상이 되는 값 (`40001 + 65536` 등) 이 6자리와 겹치지 않는지 단위 테스트로 보인다.

**완료 조건:** 위 테스트의 4개 통과 (`A20261228-2` 표시 삭제). 큐 154 보다 먼저 한다 (154 를 먼저 고치면 지금 에러로 끝나는 주소도 조용히 틀린 값이 된다).

## A20261228-3. Modbus 클라이언트: 통신이 실패해도 `fb_read` 가 `FB_OK` 와 옛 값을 돌려준다

**문제:** 클라이언트의 `fb_read` 는 마지막 폴링이 성공했는지 보지 않고 로컬 미러 값을 `FB_OK` 로 돌려준다. PLC 가 예외로만 답하면 한 번도 읽은 적 없는
0 이 정상 값으로 나오고 `fb_health.connected` 도 1 이다. PLC 가 꺼지면 `connected` 는 1초 안에 0 이 되지만 읽기는 계속 옛 값과 `FB_OK` 다.
같은 조건의 SLMP 클라이언트는 `FB_ERR_IO` 를 돌려준다. 2026-12-13 감사의 "확인 필요 2" 를 확정했다.

**근거 (파일:함수):** `adapters/modbus/modbus_adapter.c` `mb_poll_cycle` (실패해도 `last_error` 문자열만 바꾼다), `mb_read_point`.

**재현:** `…::test_modbus_client_read_reports_comm_failure` (`--runxfail`).

```
exception: fb_read_u32 가 ['R', '0', '0']     (rc 0 = FB_OK, 값 0)
killed:    fb_read_u32 가 ['R', '0', '100']   (PLC 프로세스 종료 1.5 s 뒤)
```

**기대값과 출처:** `docs/app_api.md` — `FB_ERR_IO` = "어댑터 connect/read/write I/O". SLMP 어댑터의 같은 동작. pymodbus 도 예외 응답·연결 실패를 값이 아니라
오류로 돌려준다.

**수정 범위:** `adapters/modbus/`, `tests/` (필요하면 `stacks/modbus/`). 포인트마다 마지막 폴링 결과를 두고, 한 번도 성공하지 못했거나 마지막 폴링이 실패했으면
(재연결 백오프 포함) `fb_read` 가 `FB_ERR_IO` 가 되게 한다. 다음 폴링이 성공하면 다시 `FB_OK`. 서버 역할은 바뀌지 않는다.
앱이 보는 동작이 바뀌므로 `docs/app_api.md`·`docs/modbus_stack.md` 에 적는다 (`docs/` 두 파일 허용).

**완료 조건:** 위 테스트의 3개 통과 (`A20261228-3` 표시 삭제). 단위 테스트로 실패 → 회복 → `FB_OK` 를 보인다.

## A20261228-4. Modbus·SLMP 서버: 연결 하나가 계속 보내면 다른 클라이언트와 앱이 멈춘다

**문제:** 서버는 한 연결에서 `recv` 가 `EAGAIN` 을 낼 때까지 상한 없이 처리한다. 상대가 처리 속도보다 빨리 보내면 그 연결만 돈다. 이 루프가 런타임 잠금
안에서 돌아 앱의 `fb_read`·`fb_stop` 도 멈춘다. 인증은 없다. EIP 큐 166 과 같은 유형이다.

**근거 (파일:함수):** `stacks/modbus/src/mb_stack.c` `serve_client`, `stacks/slmp/src/slmp_stack.c` `serve_client` 의 `for (;;)`.

**재현:** `…::test_one_client_cannot_starve_others[modbus|slmp]` (`--runxfail`).

```
modbus: 평소 최대 0.6 ms, 연결 하나 폭주 중 최대 1500 ms (테스트의 대기 한도)
slmp:   평소 최대 0.3 ms, 연결 하나 폭주 중 최대 1500 ms (테스트의 대기 한도)
```

**기대값과 출처:** POSIX `poll()` 은 레벨 트리거라, 다 읽지 않고 나와도 다음 `poll()` 이 바로 깨어난다. 연결마다 처리량을 제한해도 데이터를 잃지 않는다.
시험 빌드 (연결당 `recv` 4회) 에서 최대 응답이 1 ms (Modbus)·4 ms (SLMP) 로 줄었다.

**수정 범위:** `stacks/modbus/`, `stacks/slmp/`, `tests/`. 연결마다 poll 한 번의 `recv` (또는 요청) 수를 제한한다. 수신 버퍼에 온전한 요청이 남은 채로 나오면
소켓이 읽기 가능이 아니어도 다음 poll 에서 처리해야 한다 (`wait_fds` 의 timeout 0). 큐 153 (응답을 읽지 않는 마스터의 CPU 100%) 은 같은 함수라 한 PR 이어도 된다.

**완료 조건:** 위 테스트 2개 통과 (`A20261228-4` 표시 삭제), 파이프라인 요청·느린 독자 기존 테스트 그대로. 단위 테스트로 상한을 넘는 파이프라인 요청이 빠짐없이
순서대로 처리됨을 보인다.

## A20261228-5. 코어: 앱의 `fb_read` 가 사이클 스레드에 밀려 수십 초까지 돌아오지 않는다

**문제:** 사이클 스레드는 poll 동안 런타임 잠금을 쥐고, 놓자마자 다시 잡는다. poll 이 사이클보다 길면 (Modbus 클라이언트가 포인트 10개를 응답 5 ms 인 PLC 에서
읽으면 약 50 ms) 앱 스레드가 잠금을 얻지 못한다. PLC 도 정상이고 부하도 없는데 `fb_read` 한 번이 31.6 s 동안 돌아오지 않은 적이 있다. `fb_stop` 도 같은 잠금을
기다린다. `poll_interval_ms` 를 주면 거의 생기지 않지만 (100 에서 평균 2 ms, 최대 57 ms) 기본값에는 없다.

**근거 (파일:함수):** `core/fb_api.c` `event_step`·`run_cycle_loop` — `pthread_mutex_unlock(&rt->mu)` 뒤 쉬지 않고 다시 lock. 마감을 놓친 상태라
`clock_nanosleep` 도 바로 돌아온다. glibc 기본 뮤텍스는 대기 순서를 보장하지 않는다.

**재현:** `…::test_app_read_waits_at_most_about_one_poll` (`--runxfail`).

```
poll 약 50 ms, fb_read 최대 31629 ms (시간 제한을 넣기 전 첫 실행)
부하가 있던 때의 측정 5 s × 3: 평균 226 / 253 / 649 ms, 최대 1076 / 806 / 2329 ms
```

**기대값과 출처:** `docs/app_api.md` — 앱 읽기/쓰기는 사이클과 동시에 부를 수 있다. 앱은 길어야 진행 중인 poll 하나를 기다리면 된다.
시험 빌드 (잠금을 놓은 뒤 100 µs 쉼) 에서 평균 53 ms, 최대 55 ms (poll 하나) 로 줄었다. 시험 빌드의 방법이 정답이라는 뜻은 아니다.

**수정 범위:** `core/`, `tests/`. 앱 API 가 기다리고 있으면 사이클 스레드가 양보한다 (대기자 수 + 조건 변수, 또는 순서를 지키는 잠금). 기다리는 쪽이 없으면 지금과
같이 바로 다음 사이클로 간다. `fb_stop` 은 잠금을 얻기 전에 종료 플래그를 세운다. 프로토콜 분기를 넣지 않는다.
**스케줄러 변경이라** `CLAUDE.md` "테스트 관련 메모" 의 8 ms 사이클 여유 폭과 비교해 지터 회귀가 없음을 PR 에 수치로 적는다. `core/` 를 바꾸는 PR 이라 병합은
담당자가 한다.

**완료 조건:** 위 테스트 통과 (`A20261228-5` 표시 삭제). 단위 테스트로 poll 중 `fb_stop` 이 poll 하나 안에 돌아옴을 보인다. 기존 reload·stop 테스트와 TSan 통과.

## 다음 라운드 후보 (재현됨, 이번 등록 상한 밖)

1. PLC 가 꺼지면 Modbus·SLMP 클라이언트가 포인트마다, 사이클마다 WARN 을 찍는다. 100포인트·`cycle_ms` 8 에서 725 kB/s (하루 약 62 GB, 검증 담당 측정).
2. Modbus 클라이언트의 `wait_readable` 이 `select` 를 써서, fd 번호가 1024 이상이면 프로세스가 종료된다 (`FD_SETSIZE`, 하위 에이전트 재현).
3. SLMP 클라이언트 `wait_fd` 가 `EINTR` 을 오류로 보고 연결을 버린다 (하위 에이전트 재현).
4. `byte_offset` 이 음수면 앱 쓰기가 스택 메모리를 덮는다 (`slmp_adapter.c`, `modbus_adapter.c`, ASan, 하위 에이전트 재현). 큐 161 과 함께 "음수 설정 거부" 로 묶을 만하다.
5. 클라이언트 역할의 데몬은 시작할 때 PLC 에 연결하지 못하면 종료한다 (SLMP 확인). 장비 전원 순서에 따라 서비스 관리자의 재시작이 필요하다 — 문서화하거나 재시도할지 담당자 결정.
6. 예제 config 의 `psk_hex` 가 `1111…` 이다. 문서는 제품에 쓰지 말라고 하지만 실행 때 경고가 없다.

## 확인 필요

- PROFINET 의 RPC (34964)·SNMP (161) 소켓이 모든 인터페이스에서 듣는다. NIC 가 여러 개인 배포를 지원 대상으로 볼지에 따라 결함 여부가 갈린다 (재현하지 않음).
- `max_clients` 와 `max_conn_per_ip` 기본값이 둘 다 4 라, IP 하나가 Modbus·SLMP 서버 슬롯을 모두 차지할 수 있다. 문서에 적힌 기본값이다.
- `bcd16`/`bcd32` 는 scale 이 없으면 BCD 를 풀지 않는다 (2026-10-04 "확인 필요 2" 그대로).
