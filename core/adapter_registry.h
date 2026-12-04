#ifndef ADAPTER_REGISTRY_H
#define ADAPTER_REGISTRY_H

#include "protocol_adapter.h"

typedef protocol_adapter_t *(*adapter_ctor_fn)(void);

/*
 * config.json 의 "protocol" 문자열로 어댑터 생성자를 찾는다.
 * 실패 시 NULL. 새 프로토콜 추가 시 adapter_registry.c 의
 * 정적 테이블에 한 줄만 추가하면 된다.
 */
adapter_ctor_fn adapter_registry_lookup(const char *protocol_name);

/*
 * 단위 테스트 전용. 앱 API 가 아니다.
 * protocol_name 이 비어 있거나 ctor 가 NULL 이면 등록을 지운다.
 * 프로덕션 테이블에 없는 이름만 추가된다 (같은 이름이면 테이블이 우선).
 * fb_open 보다 먼저 호출하고, 사이클 스레드가 돈 뒤에는 바꾸지 않는다.
 */
void adapter_registry_test_set(const char *protocol_name, adapter_ctor_fn ctor);

#endif /* ADAPTER_REGISTRY_H */
