# 2026-12-26 — EIP HMAC 계산 실패 처리 (#332 검증 중 발견)

- 기준 커밋: `main` `c58202d` (#332 병합 직후).
- 출처: #332 (큐 121, A20261112-1) 검증. PR 본문의 "발견한 다른 문제" 는 없음이고, 검증 담당이 코드 검토에서 찾았다.
- 판단: 검증 담당 (루틴 직접 재현).
- 결과: 큐 164 (A20261226-1, 낮음). 릴리스 게이트에는 넣지 않는다 (아래 "등급").

## A20261226-1. HMAC 계산이 실패해도 검증이 그 사실을 모르고 비교한다 (fail-open)

**문제:** 자체 보안 프로파일 (`security_class >= 1`) 의 MAC 검증은 계산 함수의 실패를 받지 못한다. 메모리 할당 실패 등으로
HMAC 이 계산되지 않으면, 초기화되지 않은 스택 값이나 0 으로 채운 값을 받은 MAC 과 비교한다. 그 값과 같은 MAC 을 보낸 요청은
PSK 를 몰라도 수락된다. 계산하지 못했으면 거부해야 한다.

**근거 (파일:함수):** `stacks/ethernetip/src/eip_crypto.c`
- `eip_hmac_sha256` — 반환형이 `void` 이고 OpenSSL `HMAC()` 의 NULL 반환을 버린다.
- `eip_hmac_verify` — `uint8_t calc[EIP_HMAC_LEN];` 를 초기화하지 않고 위 함수 뒤에 바로 비교한다. #332 이전부터 있던 코드다.
- `eip_hmac_sha256_parts` (#332) — `EVP_MAC_update`·`EVP_MAC_final` 의 반환값을 버리고, 대체 경로의 `malloc` 이 실패하면 `out` 을 0 으로 채운다.
- `eip_hmac_verify_parts` — 위 결과를 그대로 비교한다. 0 으로 채운 MAC 이 맞는 것으로 나온다.
- 호출자 `stacks/ethernetip/src/eip_sec.c` `eip_sec_check_ucmm` (검사), `eip_sec_append_mac_item` (생성 — 실패해도 틀린 MAC 을 붙인다).

**재현 (스크래치 하네스, 테스트 바이너리에서 `malloc` 을 재정의해 검증 호출 동안만 NULL 반환):**

```
eip_hmac_verify_parts, 재료 1404 바이트, MAC = 0 × 32
  정상                -> -1 (거부)
  malloc 실패         ->  0 (수락)
eip_hmac_verify, 재료 572 바이트, 직전 스택 값과 같은 MAC (00/55/aa/ff), malloc 실패
  #332 이전 main      ->  0 (수락) ×4
  #332                ->  0 (수락) ×4
```

**기대값과 출처:** OpenSSL `HMAC(3)`·`EVP_MAC(3)` — `HMAC()` 은 오류 때 NULL, `EVP_MAC_init/update/final` 은 오류 때 0 을 돌려주므로
호출자가 확인해야 한다. 같은 저장소의 A20261112-1 보고서 기준 "자를 수밖에 없으면 거부해야 한다 (fail-closed)" 와 같은 원칙이다.

**등급 — 낮음:** 할당 실패가 나야 닿는다. Linux 기본 설정 (overcommit) 에서 이 크기의 `malloc` 은 사실상 실패하지 않고, 원격에서 실패
시점을 고를 수 있다는 근거도 찾지 못했다. 그래서 릴리스 게이트 기준 (b) 에 넣지 않았다. 담당자가 게이트에 넣기로 하면 표에 더한다.

**수정 범위:** `stacks/ethernetip/`, `tests/`.
- 계산 함수가 성공·실패를 돌려준다 (`int`). OpenSSL 반환값을 모두 확인하고, 길이가 32 가 아니면 실패로 본다.
- 검증 함수는 계산이 실패하면 비교하지 않고 거부한다.
- `eip_sec_append_mac_item` 은 실패하면 0 을 돌려준다. Originator 는 이미 0 을 `-EPERM` 으로 처리한다.
- `eip_hmac_sha256` 을 쓰는 `tools/ctt/proto/ethernetip/eip_plugin.c` 는 반환값을 쓰지 않아도 그대로 빌드되므로 바꾸지 않는다.

**완료 조건:** 단위 테스트에서 할당 실패를 주입하면 (테스트 바이너리의 `malloc` 재정의 등) 0 MAC 과 임의 MAC 이 모두 거부되고,
생성 쪽은 MAC 항목을 붙이지 않는다. 정상 경로의 `test_eip_t_a20261112_1` 은 그대로 통과한다. (오라클 DUT 는 보안 옵션이 없어 단위 테스트로 본다.)

## 선별 메모 (큐에 넣지 않음)

- **Originator 재연결이 최대 2 s 막힘** (#330 검증 메모): 대상이 꺼져 있으면 재연결을 시도하는 읽기·쓰기 요청이 connect 타임아웃 2 s 만큼
  막힌다. 재연결은 앱의 요청에서만 일어나고 (`eip_client.c` `eip_originator_ensure_connected`), 실패 뒤에는 백오프 동안 `-EAGAIN` 을 바로 돌려준다.
  Modbus 클라이언트와 같은 방식이고 A20261025-3 수정 범위의 "요청 시 재연결" 과 맞아 결함으로 보지 않는다.
- **PROFINET HMAC 은 해당 없음:** `stacks/profinet/src/pn_crypto.c` 는 할당 없는 자체 SHA-256/HMAC 이라 계산이 실패할 경로가 없다.
