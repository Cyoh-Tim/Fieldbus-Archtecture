# 2026-12-30 — PROFINET 포인트 길이 기본값, 명시한 짧은 길이 (#343 후속)

- 기준 커밋: `main` `fa68d0a` (#345 병합 직후).
- 출처: #343 (큐 97, A20261025-4) 검증. A20261025-4 보고서가 "같은 패턴이 PN 어댑터에 있다 (범위 밖)" 고 적은 것을 확인했다.
- 판단: 검증 담당 (루틴 직접 재현).
- 결과: 큐 176 (A20261230-1, 높음, **v0.3.0 게이트 — 담당자 결정 2026-12-30**), 큐 177 (A20261230-2, 낮음).
- 오라클: `tests/oracle/test_audit_20261230.py` — known_defect 4개, 대조군 3개.

## A20261230-1. PROFINET 어댑터가 `length` 를 생략한 숫자 포인트를 1바이트로 다룬다

**문제:** 포인트에 `length` 가 없으면 어댑터가 1 로 둔다. 코어는 숫자 크기를 `data_type` 으로 정해 빅 엔디안 2·4·8바이트를 넘기므로, 어댑터는 그중 앞
1바이트만 IO 데이터에 쓰고, 읽을 때도 1바이트만 읽는다. 에러는 없다. 작은 값은 앞 바이트가 0 이라 **항상 0 으로** 나간다.
스키마는 `length` 를 필수로 두지 않는다. EIP 어댑터의 같은 결함은 #343 에서 고쳤다.

**근거 (파일:함수):** `adapters/profinet/profinet_adapter.c` 포인트 파싱의 `pt->length = cJSON_IsNumber(length) ? length->valueint : 1;`,
`pn_write_point`·`pn_read_point` 가 그 길이로 자른다. scale 이 있는 포인트는 `pn_type_wire_len` 을 써서 영향이 없다.

**재현:** `tests/oracle/test_audit_20261230.py` (`--runxfail`, DUT `pn_oracle_app`).

```
uint16 300   → 선로 01 00        (기대 01 2C, 컨트롤러 UINT = 256)
uint32 70000 → 선로 00 00 00 00  (기대 00 01 11 70)
형식 생략 5  → 선로 00 00        (기대 00 05)
컨트롤러가 쓴 UINT 300 → 앱이 1 로 읽음
```

`length` 를 적은 포인트와 uint8 은 정상이다 (대조군). Modbus·SLMP 어댑터는 같은 설정에서 모두 맞다 (uint16·uint32·int32·float·형식 생략, pymodbus·pymcprotocol 로 확인).
예제 config 는 `length` 를 적어 두어 영향이 없다.

**기대값과 출처:** PROFINET IO 데이터의 기본 타입 크기 (GSDML `DataType` Unsigned16 2바이트, Unsigned32 4바이트, 빅 엔디안). 저장소 관례: 코어·Modbus·SLMP·EIP 모두
숫자 크기 = 타입 크기, `data_type` 기본 uint16.

**수정 범위:** `adapters/profinet/`, `tests/`. `length` 가 없거나 0 이하면 숫자 타입은 타입 크기를 쓴다 (`pn_type_wire_len`). `data_type` 이 없으면 uint16.
문자열·raw 와 `length` 를 적은 포인트의 동작은 바꾸지 않는다. IO 크기 (`input_len`·`output_len`) 를 넘게 되는 포인트가 있으면 지금처럼 에러로 드러나야 한다.

**완료 조건:** 오라클 4개 통과 (`A20261230-1` 표시 삭제), 기존 PN 오라클 그대로. 단위 테스트로 8바이트 타입과 `length` 0 을 보인다.

## A20261230-2. 숫자 포인트에 타입보다 짧은 `length` 를 적으면 말없이 잘린다 (EIP·PN, 낮음)

**문제:** `{"data_type": "uint16", "length": 1}` 처럼 타입보다 짧은 길이를 적으면 `fb_open` 이 성공하고, 쓰기도 `FB_OK` 인데 값이 1바이트로 잘린다
(EIP: 300 → 앱이 1 로 되읽음, #343 검증에서 확인). 설정 실수가 있어야 하고 전부터 있던 동작이라 게이트에는 넣지 않는다.

**근거 (파일:함수):** `adapters/ethernetip/ethernetip_adapter.c` `parse_points`, `adapters/profinet/profinet_adapter.c` 포인트 파싱. PN 은 코드로만 확인했다.

**기대값과 출처:** 저장소 관례 (숫자 크기 = 타입 크기). 같은 저장소의 다른 설정 오류처럼 포인트 이름과 함께 알려야 한다.

**수정 범위:** `adapters/ethernetip/`, `adapters/profinet/`, `tests/`. 숫자 타입에서 `length` 가 타입 크기의 배수가 아니면 `LOG_ERROR` 와 함께 init 실패.

**완료 조건:** 단위 테스트로 두 어댑터의 거부와, 배수 길이 (배열) 가 지금처럼 동작함을 보인다.

## 담당자 결정 기록

- 2026-12-28: v0.3.0 게이트의 `core/` 변경 2건 (큐 136, 175) 은 검증 PASS 면 검증 담당이 병합한다. 다른 `core/`·`include/` 변경에는 적용하지 않는다.
- 2026-12-30: 큐 176 을 v0.3.0 게이트에 더한다.
