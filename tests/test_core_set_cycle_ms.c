/*
 * A20261017-1 완료 조건 (담당자 결정 2026-12-18).
 * 가짜 어댑터로 코어가 session_build() 에서 set_cycle_ms 콜백을
 *   1. init() 전에 한 번,
 *   2. 유효 cycle_ms (설정 16 -> 16, 0 -> 8, -5 -> 8) 로 부르고,
 *   3. 콜백이 NULL 이어도 fb_open 이 열리며,
 *   4. fb_reload 시 새 어댑터에도 init() 전에 부르는지 확인한다.
 * 프로토콜 스택은 쓰지 않는다.
 */

#include "fb_api.h"

#include "../core/adapter_registry.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PROTO_NAME "fb_set_cycle_ms_test"

static int g_fail;
static int g_with_cb;
static int g_seq;
static int g_set_calls;
static int g_init_calls;
static int g_set_seq;
static int g_init_seq;
static int g_got_cycle_ms;

static void reset_state(int with_cb)
{
    g_with_cb = with_cb;
    g_seq = 0;
    g_set_calls = 0;
    g_init_calls = 0;
    g_set_seq = 0;
    g_init_seq = 0;
    g_got_cycle_ms = -999;
}

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

static void fake_set_cycle_ms(protocol_adapter_t *self, int cycle_ms)
{
    (void)self;
    g_set_calls++;
    g_set_seq = ++g_seq;
    g_got_cycle_ms = cycle_ms;
}

static int fake_init(protocol_adapter_t *self, const char *protocol_params_json,
                     const char *points_json)
{
    (void)self;
    (void)protocol_params_json;
    (void)points_json;
    g_init_calls++;
    g_init_seq = ++g_seq;
    return 0;
}

static int fake_connect(protocol_adapter_t *self)
{
    (void)self;
    return 0;
}

static void fake_disconnect(protocol_adapter_t *self) { (void)self; }
static void fake_poll(protocol_adapter_t *self) { (void)self; }
static void fake_destroy(protocol_adapter_t *self) { free(self); }

static protocol_adapter_t *fake_create(void)
{
    protocol_adapter_t *a = calloc(1, sizeof(*a));
    if (!a) {
        return NULL;
    }
    a->name = PROTO_NAME;
    if (g_with_cb) {
        a->set_cycle_ms = fake_set_cycle_ms;
    }
    a->init = fake_init;
    a->connect = fake_connect;
    a->disconnect = fake_disconnect;
    a->poll_cycle = fake_poll;
    a->destroy = fake_destroy;
    return a;
}

static int write_cfg(const char *path, int cycle_ms)
{
    FILE *f = fopen(path, "w");
    if (!f) {
        return -1;
    }
    int rc = fprintf(f,
                     "{\n"
                     "  \"protocol\": \"%s\",\n"
                     "  \"device\": {\"name\": \"set_cycle_ms\", \"role\": \"server\"},\n"
                     "  \"cycle_ms\": %d,\n"
                     "  \"protocol_params\": {},\n"
                     "  \"points\": []\n"
                     "}\n",
                     PROTO_NAME, cycle_ms);
    if (fclose(f) != 0 || rc < 0) {
        return -1;
    }
    return 0;
}

static void check_open_case(const char *dir, const char *file, int cfg_cycle_ms,
                            int want_cycle_ms, int with_cb)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", dir, file);
    expect(write_cfg(path, cfg_cycle_ms) == 0, "write config");

    reset_state(with_cb);
    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    if (rc != FB_OK || !rt) {
        fprintf(stderr, "FAIL: %s fb_open rc=%d (%s)\n", file, rc,
                fb_strerror(rc));
        g_fail = 1;
        unlink(path);
        return;
    }

    if (with_cb) {
        if (g_set_calls != 1 || g_init_calls != 1 || g_set_seq != 1 ||
            g_init_seq != 2 || g_got_cycle_ms != want_cycle_ms) {
            fprintf(stderr,
                    "FAIL: %s set_calls=%d init_calls=%d set_seq=%d "
                    "init_seq=%d got_cycle_ms=%d want=%d\n",
                    file, g_set_calls, g_init_calls, g_set_seq, g_init_seq,
                    g_got_cycle_ms, want_cycle_ms);
            g_fail = 1;
        }
    } else {
        if (g_set_calls != 0 || g_init_calls != 1 || g_init_seq != 1) {
            fprintf(stderr,
                    "FAIL: %s (NULL cb) set_calls=%d init_calls=%d "
                    "init_seq=%d\n",
                    file, g_set_calls, g_init_calls, g_init_seq);
            g_fail = 1;
        }
    }

    expect(fb_close(rt) == FB_OK, "fb_close");
    unlink(path);
}

static void check_reload_case(const char *dir)
{
    char p1[256], p2[256];
    snprintf(p1, sizeof(p1), "%s/reload_1.json", dir);
    snprintf(p2, sizeof(p2), "%s/reload_2.json", dir);
    expect(write_cfg(p1, 16) == 0, "write reload_1");
    expect(write_cfg(p2, 12) == 0, "write reload_2");

    reset_state(1);
    fb_runtime_t *rt = NULL;
    expect(fb_open(p1, &rt) == FB_OK && rt != NULL, "reload fb_open");
    if (rt) {
        reset_state(1);
        expect(fb_reload(rt, p2) == FB_OK, "fb_reload");
        if (g_set_calls != 1 || g_init_calls != 1 || g_set_seq != 1 ||
            g_init_seq != 2 || g_got_cycle_ms != 12) {
            fprintf(stderr,
                    "FAIL: reload set_calls=%d init_calls=%d set_seq=%d "
                    "init_seq=%d got_cycle_ms=%d want=12\n",
                    g_set_calls, g_init_calls, g_set_seq, g_init_seq,
                    g_got_cycle_ms);
            g_fail = 1;
        }
        expect(fb_close(rt) == FB_OK, "reload fb_close");
    }
    unlink(p1);
    unlink(p2);
}

int main(void)
{
    char dir[] = "/tmp/fbcycleXXXXXX";
    if (!mkdtemp(dir)) {
        fprintf(stderr, "FAIL: mkdtemp: %s\n", strerror(errno));
        return 1;
    }

    adapter_registry_test_set(PROTO_NAME, fake_create);

    check_open_case(dir, "cycle_16.json", 16, 16, 1);
    check_open_case(dir, "cycle_0.json", 0, 8, 1);
    check_open_case(dir, "cycle_neg.json", -5, 8, 1);
    check_open_case(dir, "null_cb.json", 16, 0, 0);
    check_reload_case(dir);

    adapter_registry_test_set(NULL, NULL);
    rmdir(dir);

    if (g_fail) {
        fprintf(stderr, "test_core_set_cycle_ms: FAILED\n");
        return 1;
    }
    printf("test_core_set_cycle_ms: ok\n");
    return 0;
}
