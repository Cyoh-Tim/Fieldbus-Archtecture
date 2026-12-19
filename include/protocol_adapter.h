#ifndef PROTOCOL_ADAPTER_H
#define PROTOCOL_ADAPTER_H

#include <poll.h>
#include <stddef.h>
#include <stdint.h>

/*
 * 모든 프로토콜 어댑터(Modbus/SLMP/CC-Link/EtherNet-IP/PROFINET/...)가
 * 구현해야 하는 공통 인터페이스.
 *
 * 코어(core/)는 이 구조체의 함수 포인터만 호출하며, 각 프로토콜의
 * 세부 사항(레지스터 주소 체계, 프레임 포맷, 벤더 SDK API 등)은
 * 전혀 알지 못한다. 새 프로토콜을 추가할 때는
 *  1) adapters/<name>/ 에 이 인터페이스를 구현하고
 *  2) core/adapter_registry.c 에 생성자 함수 1줄만 등록
 * 하면 된다. 코어 코드는 수정하지 않는다.
 */

typedef struct point_value {
    uint8_t *data; /* raw byte 버퍼 (호출자 소유) */
    size_t len;
} point_value_t;

typedef struct protocol_adapter protocol_adapter_t;

struct protocol_adapter {
    const char *name; /* 예: "modbus_tcp", "slmp" */
    void *ctx;         /* 어댑터별 내부 상태 (구현체가 malloc) */

    /*
     * (선택) 세션의 유효 cycle_ms 전달. 코어는 세션을 만들 때 init() 전에
     * 이 함수 포인터가 NULL 이 아니면 한 번 호출한다. 값은 사이클 루프와 같은
     * 규칙(1 미만이면 8)으로 정규화한 양수다.
     *
     * 주기형 어댑터(EtherNet/IP·PROFINET)가 최소 주기 등을 cycle_ms 에 맞출 때
     * 쓴다. NULL 인 어댑터(Modbus·SLMP·CC-Link 스텁 등)는 기존 동작 그대로다.
     */
    void (*set_cycle_ms)(protocol_adapter_t *self, int cycle_ms);

    /* protocol_params_json / points_json 은 config.json 의 해당 서브객체를
     * cJSON_PrintUnformatted 한 문자열이다. 코어는 내용을 해석하지 않고
     * 그대로 넘긴다. 성공 시 0, 실패 시 음수 errno 스타일 값을 반환. */
    int (*init)(protocol_adapter_t *self,
                const char *protocol_params_json,
                const char *points_json);

    int (*connect)(protocol_adapter_t *self);
    void (*disconnect)(protocol_adapter_t *self);

    /* 어댑터 내부 폴링/송수신. 호출 시점은 아래 wait_fds 구현 여부로 정해진다. */
    void (*poll_cycle)(protocol_adapter_t *self);

    /*
     * (선택) 이벤트 구동. 요청-응답형 프로토콜(Modbus 서버 등)은 주기가 없으므로
     * 고정 cycle_ms 로 깨어날 필요 없이, 소켓에 데이터가 올 때 바로 처리한다.
     *
     * 어댑터가 기다릴 fd 를 fds[0..cap) 에 채우고 개수를 반환한다. *timeout_ms 에는
     * fd 이벤트가 없어도 poll_cycle 을 불러야 하는 시간(ms, 유휴 연결 정리 등)을,
     * 필요 없으면 -1 을 넣는다. 코어는 poll() 이 깨면 poll_cycle 을 호출한다.
     *
     * NULL 이거나 음수를 반환하면 코어는 cycle_ms 고정 주기로 poll_cycle 을 부른다
     * (EtherNet/IP·PROFINET 의 주기 I/O, Modbus 클라이언트의 폴링 등).
     */
    int (*wait_fds)(protocol_adapter_t *self, struct pollfd *fds, int cap,
                    int *timeout_ms);

    int (*read_point)(protocol_adapter_t *self, const char *point_name,
                       point_value_t *out);
    int (*write_point)(protocol_adapter_t *self, const char *point_name,
                        const point_value_t *value);

    /* connected: 1/0, err_buf 에 마지막 에러 메시지(없으면 빈 문자열) */
    int (*health)(protocol_adapter_t *self, int *connected, char *err_buf,
                  size_t err_buf_len);

    void (*destroy)(protocol_adapter_t *self);
};

#endif /* PROTOCOL_ADAPTER_H */
