#include "fb_api.h"

/* core/ 는 fieldbus 공개 include 가 아니다. T8 은 CMakeLists.txt 를 바꾸지
 * 않으므로 테스트에서만 상대 경로로 config_load 를 호출한다. */
#include "../core/config_loader.h"

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int g_fail;

static int write_file(const char *path, const char *body);

static void expect(int cond, const char *msg)
{
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail = 1;
    }
}

/* [YYYY-MM-DD HH:MM:SS][ERROR][config] <message> */
static int is_config_error_log(const char *buf, const char *message)
{
    int y, mo, d, h, mi, s;
    char level[16];
    char component[16];
    int n = 0;

    if (!buf || !message) {
        return 0;
    }
    if (sscanf(buf, "[%d-%d-%d %d:%d:%d][%15[^]]][%15[^]]] %n", &y, &mo, &d, &h,
               &mi, &s, level, component, &n) < 8 ||
        n <= 0) {
        return 0;
    }
    if (y < 1970 || mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 ||
        mi < 0 || mi > 59 || s < 0 || s > 60) {
        return 0;
    }
    if (strcmp(level, "ERROR") != 0 || strcmp(component, "config") != 0) {
        return 0;
    }
    return strncmp(buf + n, message, strlen(message)) == 0;
}

/* config_load 가 남기는 stderr 만 임시 파일로 받는다. 호출 후 stderr 는 복구된다. */
static int load_and_capture(const char *dir, const char *path, char *out,
                            size_t outlen, int *rc_out)
{
    char tmpl[64];
    int nw = snprintf(tmpl, sizeof(tmpl), "%s/cap_XXXXXX", dir);
    if (nw < 0 || (size_t)nw >= sizeof(tmpl)) {
        return -1;
    }
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        return -1;
    }
    int saved = dup(fileno(stderr));
    if (saved < 0) {
        close(fd);
        unlink(tmpl);
        return -1;
    }
    fflush(stderr);
    if (dup2(fd, fileno(stderr)) < 0) {
        close(saved);
        close(fd);
        unlink(tmpl);
        return -1;
    }

    daemon_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    int rc = config_load(path, &cfg);
    if (rc == 0) {
        config_free(&cfg);
    }
    fflush(stderr);
    if (dup2(saved, fileno(stderr)) < 0) {
        close(saved);
        close(fd);
        unlink(tmpl);
        return -1;
    }
    close(saved);

    if (lseek(fd, 0, SEEK_SET) < 0) {
        close(fd);
        unlink(tmpl);
        return -1;
    }
    size_t got = 0;
    while (got + 1 < outlen) {
        ssize_t nread = read(fd, out + got, outlen - 1 - got);
        if (nread < 0) {
            close(fd);
            unlink(tmpl);
            return -1;
        }
        if (nread == 0) {
            break;
        }
        got += (size_t)nread;
    }
    out[got] = '\0';
    close(fd);
    unlink(tmpl);
    *rc_out = rc;
    return 0;
}

static void expect_config_error(const char *dir, const char *path,
                                const char *message, const char *what)
{
    char logbuf[512];
    int rc = 0;
    if (load_and_capture(dir, path, logbuf, sizeof(logbuf), &rc) != 0) {
        fprintf(stderr, "FAIL: %s (stderr capture failed)\n", what);
        g_fail = 1;
        return;
    }
    if (rc >= 0 || !is_config_error_log(logbuf, message)) {
        fprintf(stderr, "FAIL: %s (rc=%d) captured stderr:\n%s\n", what, rc,
                logbuf);
        g_fail = 1;
    }
}

/* T8: 파일 없음 / JSON 파싱 실패 / protocol 필드 없음. */
static void test_config_load_error_logs(const char *dir)
{
    char missing[256];
    char badjson[256];
    char noproto[256];
    snprintf(missing, sizeof(missing), "%s/missing.json", dir);
    snprintf(badjson, sizeof(badjson), "%s/badjson.json", dir);
    snprintf(noproto, sizeof(noproto), "%s/noproto.json", dir);

    expect(write_file(badjson, "ad") == 0, "write badjson");
    expect(write_file(noproto, "{\"device\":{\"name\":\"x\"}}\n") == 0,
           "write noproto");

    char open_msg[320];
    snprintf(open_msg, sizeof(open_msg), "파일을 열 수 없음: %s", missing);
    expect_config_error(dir, missing, open_msg, "config log: missing file");
    expect_config_error(dir, badjson, "JSON 파싱 실패: ", "config log: bad json");
    expect_config_error(dir, noproto, "\"protocol\" 필드가 없거나 문자열이 아님",
                        "config log: no protocol");
}

static int write_file(const char *path, const char *body)
{
    FILE *f = fopen(path, "w");
    if (!f) {
        return -1;
    }
    if (fputs(body, f) == EOF) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

static const char *k_cfg =
    "{\n"
    "  \"protocol\": \"modbus_tcp\",\n"
    "  \"device\": {\"name\": \"fb_api_test\", \"role\": \"server\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"role\": \"server\", \"ip\": \"127.0.0.1\", \"port\": 15559,\n"
    "    \"unit_id\": 1, \"max_clients\": 2, \"client_timeout_ms\": 100\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"barcode_value\", \"access\": \"read\",\n"
    "     \"data_type\": \"string\", \"length\": 32,\n"
    "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40001}}},\n"
    "    {\"name\": \"temperature\", \"access\": \"read\",\n"
    "     \"data_type\": \"u16\", \"scale\": 0.1,\n"
    "     \"address\": {\"modbus\": {\"type\": \"4x\", \"start\": 40020}}},\n"
    "    {\"name\": \"count\", \"access\": \"read\",\n"
    "     \"data_type\": \"uint16\",\n"
    "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40030}}},\n"
    "    {\"name\": \"trigger\", \"access\": \"write\",\n"
    "     \"data_type\": \"bool\",\n"
    "     \"address\": {\"modbus\": {\"type\": \"coil\", \"start\": 1}}}\n"
    "  ]\n"
    "}\n";

static const char *k_cfg2 =
    "{\n"
    "  \"protocol\": \"modbus_tcp\",\n"
    "  \"device\": {\"name\": \"fb_api_test_reloaded\", \"role\": \"server\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"role\": \"server\", \"ip\": \"127.0.0.1\", \"port\": 15559,\n"
    "    \"unit_id\": 1, \"max_clients\": 2, \"client_timeout_ms\": 100\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"barcode_value\", \"access\": \"read\",\n"
    "     \"data_type\": \"string\", \"length\": 32,\n"
    "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40001}}},\n"
    "    {\"name\": \"count\", \"access\": \"read\",\n"
    "     \"data_type\": \"uint16\",\n"
    "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40030}}}\n"
    "  ]\n"
    "}\n";

/* stderr 를 임시 파일로 돌렸다가 복구한다. 성공 시 *out 에 캡처 내용. */
static int capture_stderr_begin(const char *dir, char *tmpl, size_t tmplen,
                                int *saved_out, int *fd_out)
{
    int nw = snprintf(tmpl, tmplen, "%s/cap_XXXXXX", dir);
    if (nw < 0 || (size_t)nw >= tmplen) {
        return -1;
    }
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        return -1;
    }
    int saved = dup(fileno(stderr));
    if (saved < 0) {
        close(fd);
        unlink(tmpl);
        return -1;
    }
    fflush(stderr);
    if (dup2(fd, fileno(stderr)) < 0) {
        close(saved);
        close(fd);
        unlink(tmpl);
        return -1;
    }
    *saved_out = saved;
    *fd_out = fd;
    return 0;
}

static int capture_stderr_end(char *tmpl, int saved, int fd, char *out,
                              size_t outlen)
{
    fflush(stderr);
    if (dup2(saved, fileno(stderr)) < 0) {
        close(saved);
        close(fd);
        unlink(tmpl);
        return -1;
    }
    close(saved);
    if (lseek(fd, 0, SEEK_SET) < 0) {
        close(fd);
        unlink(tmpl);
        return -1;
    }
    size_t got = 0;
    while (got + 1 < outlen) {
        ssize_t nread = read(fd, out + got, outlen - 1 - got);
        if (nread < 0) {
            close(fd);
            unlink(tmpl);
            return -1;
        }
        if (nread == 0) {
            break;
        }
        got += (size_t)nread;
    }
    out[got] = '\0';
    close(fd);
    unlink(tmpl);
    return 0;
}

static int listen_loopback(int *port_out)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 4) != 0) {
        close(fd);
        return -1;
    }
    socklen_t sl = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &sl) != 0) {
        close(fd);
        return -1;
    }
    *port_out = (int)ntohs(addr.sin_port);
    return fd;
}

/* core/fb_api.c 의 테스트 전용 심볼. 공개 헤더에는 없다. */
extern void fb_test_set_extra_wake_us(fb_runtime_t *rt, uint32_t us);

static int count_substr(const char *log, const char *needle)
{
    int n = 0;
    if (!log || !needle || !needle[0]) {
        return 0;
    }
    size_t len = strlen(needle);
    for (const char *p = log; (p = strstr(p, needle)) != NULL; p += len) {
        n++;
    }
    return n;
}

/*
 * T7 완료 조건: 인위적인 9ms poll_cycle 이면 경고가 나고, fb_health 로
 * 최대 지연을 µs 로 읽을 수 있다.
 *
 * poll_cycle 을 9ms 로 만드는 방법: Modbus 클라이언트 client_timeout_ms=9,
 * 응답하지 않는 루프백 listen. 읽기 한 번이 select 9ms 후 타임아웃한다.
 * cycle_ms=8 이므로 편차는 약 1ms(1000µs) 이상이다.
 *
 * fb_health_t.reserved[]:
 *   FB_HEALTH_MAX_ELAPSED_US  9ms 폴링의 경과 (9000µs 이상)
 *   FB_HEALTH_MAX_DELAY_US    8ms 사이클을 넘긴 편차 (1000µs 이상)
 *   FB_HEALTH_OVERRUN_COUNT   cycle_warn_us 를 넘긴 지터 횟수
 *   FB_HEALTH_WARN_US         config cycle_warn_us
 * 9ms 폴링은 cycle_warn_us 와 상관없이 마감 놓침 경고를 낸다.
 * 지터 초과 횟수는 편차가 cycle_warn_us 보다 클 때만 올라간다.
 */
static void test_cycle_delay_us(const char *dir, int warn_us, int expect_overrun,
                                const char *what)
{
    int port = 0;
    int lfd = listen_loopback(&port);
    if (lfd < 0 || port <= 0) {
        fprintf(stderr, "FAIL: %s (listen: %s)\n", what, strerror(errno));
        g_fail = 1;
        return;
    }

    char path[256];
    snprintf(path, sizeof(path), "%s/t7_%d.json", dir, warn_us);
    char body[1024];
    int nb = snprintf(
        body, sizeof(body),
        "{\n"
        "  \"protocol\": \"modbus_tcp\",\n"
        "  \"device\": {\"name\": \"t7\", \"role\": \"client\"},\n"
        "  \"cycle_ms\": 8,\n"
        "  \"cycle_warn_us\": %d,\n"
        "  \"protocol_params\": {\n"
        "    \"role\": \"client\", \"ip\": \"127.0.0.1\", \"port\": %d,\n"
        "    \"unit_id\": 1, \"client_timeout_ms\": 9\n"
        "  },\n"
        "  \"points\": [\n"
        "    {\"name\": \"count\", \"access\": \"read\",\n"
        "     \"data_type\": \"uint16\",\n"
        "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40001}}}\n"
        "  ]\n"
        "}\n",
        warn_us, port);
    if (nb < 0 || (size_t)nb >= sizeof(body) || write_file(path, body) != 0) {
        fprintf(stderr, "FAIL: %s (config write)\n", what);
        g_fail = 1;
        close(lfd);
        return;
    }

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    if (rc != FB_OK || !rt) {
        fprintf(stderr, "FAIL: %s (fb_open %s)\n", what, fb_strerror(rc));
        g_fail = 1;
        close(lfd);
        return;
    }

    char tmpl[64];
    int saved = -1;
    int fd = -1;
    char logbuf[8192];
    logbuf[0] = '\0';
    if (capture_stderr_begin(dir, tmpl, sizeof(tmpl), &saved, &fd) != 0) {
        fprintf(stderr, "FAIL: %s (stderr capture)\n", what);
        g_fail = 1;
        fb_close(rt);
        close(lfd);
        return;
    }

    rc = fb_start(rt);
    if (rc != FB_OK) {
        capture_stderr_end(tmpl, saved, fd, logbuf, sizeof(logbuf));
        fprintf(stderr, "FAIL: %s (fb_start %s)\n", what, fb_strerror(rc));
        g_fail = 1;
        fb_close(rt);
        close(lfd);
        return;
    }
    struct timespec pause = {0, 80 * 1000 * 1000L};
    nanosleep(&pause, NULL);
    expect(fb_stop(rt) == FB_OK, "t7 stop");

    if (capture_stderr_end(tmpl, saved, fd, logbuf, sizeof(logbuf)) != 0) {
        fprintf(stderr, "FAIL: %s (stderr restore)\n", what);
        g_fail = 1;
        fb_close(rt);
        close(lfd);
        return;
    }

    int misses = count_substr(logbuf, "사이클 마감 놓침");
    int jitter_logs = count_substr(logbuf, "지터 요약");
    int old_phrase = count_substr(logbuf, "cycle 초과");
    if (misses < 1) {
        fprintf(stderr, "FAIL: %s (no deadline-miss warning) stderr:\n%s\n",
                what, logbuf);
        g_fail = 1;
    }
    if (jitter_logs != 0 || old_phrase != 0) {
        fprintf(stderr,
                "FAIL: %s (jitter logs=%d old phrase=%d; 80ms window should "
                "have neither) stderr:\n%s\n",
                what, jitter_logs, old_phrase, logbuf);
        g_fail = 1;
    }

    fb_health_t h;
    memset(&h, 0, sizeof(h));
    expect(fb_health(rt, &h) == FB_OK, "t7 health");
    uint32_t max_elapsed = h.reserved[FB_HEALTH_MAX_ELAPSED_US];
    uint32_t avg_elapsed = h.reserved[FB_HEALTH_AVG_ELAPSED_US];
    uint32_t max_delay = h.reserved[FB_HEALTH_MAX_DELAY_US];
    uint32_t overruns = h.reserved[FB_HEALTH_OVERRUN_COUNT];
    uint32_t got_warn = h.reserved[FB_HEALTH_WARN_US];
    if (max_elapsed < 9000u || max_elapsed >= 2000000u) {
        fprintf(stderr,
                "FAIL: %s max elapsed us=%u (want 9000..1999999, µs of the "
                "9ms poll)\n",
                what, max_elapsed);
        g_fail = 1;
    }
    if (avg_elapsed == 0u || avg_elapsed > max_elapsed) {
        fprintf(stderr, "FAIL: %s avg elapsed us=%u (max %u)\n", what,
                avg_elapsed, max_elapsed);
        g_fail = 1;
    }
    if (max_delay < 1000u || max_delay >= 2000000u) {
        fprintf(stderr,
                "FAIL: %s max delay us=%u (want >=1000, µs past the 8ms "
                "cycle)\n",
                what, max_delay);
        g_fail = 1;
    }
    if (expect_overrun) {
        if (overruns < 1u) {
            fprintf(stderr, "FAIL: %s overrun count=%u (want >=1)\n", what,
                    overruns);
            g_fail = 1;
        }
    } else if (overruns != 0u) {
        fprintf(stderr, "FAIL: %s overrun count=%u (warn_us=%d, want 0)\n",
                what, overruns, warn_us);
        g_fail = 1;
    }
    if (got_warn != (uint32_t)warn_us) {
        fprintf(stderr, "FAIL: %s warn threshold us=%u (want %d)\n", what,
                got_warn, warn_us);
        g_fail = 1;
    }

    fb_close(rt);
    close(lfd);
}

/* 기상 지연만 기준을 넘고 마감은 지키는 사이클이 이어져도
 * 지터 요약은 1초에 한 번 이하다.
 *
 * A20261008-2 이후 Modbus 서버는 cycle_ms 루프를 타지 않는다. 지터 집계는
 * poll_interval_ms 가 없는 클라이언트(기존 cycle_ms 경로)로 본다. 포인트가
 * 없으면 poll_cycle 은 재연결 확인만 해서 20ms 안에 끝난다. */
static void test_jitter_summary_rate(const char *dir)
{
    const char *what = "t7 jitter summary rate";
    int port = 0;
    int lfd = listen_loopback(&port);
    if (lfd < 0 || port <= 0) {
        fprintf(stderr, "FAIL: %s (listen: %s)\n", what, strerror(errno));
        g_fail = 1;
        return;
    }

    char path[256];
    snprintf(path, sizeof(path), "%s/t7_jitter.json", dir);
    char body[1024];
    int nb = snprintf(
        body, sizeof(body),
        "{\n"
        "  \"protocol\": \"modbus_tcp\",\n"
        "  \"device\": {\"name\": \"t7jitter\", \"role\": \"client\"},\n"
        "  \"cycle_ms\": 20,\n"
        "  \"cycle_warn_us\": 100,\n"
        "  \"protocol_params\": {\n"
        "    \"role\": \"client\", \"ip\": \"127.0.0.1\", \"port\": %d,\n"
        "    \"unit_id\": 1, \"client_timeout_ms\": 50\n"
        "  },\n"
        "  \"points\": []\n"
        "}\n",
        port);
    if (nb < 0 || (size_t)nb >= sizeof(body) || write_file(path, body) != 0) {
        fprintf(stderr, "FAIL: %s (config write)\n", what);
        g_fail = 1;
        close(lfd);
        return;
    }

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    if (rc != FB_OK || !rt) {
        fprintf(stderr, "FAIL: %s (fb_open %s)\n", what, fb_strerror(rc));
        g_fail = 1;
        close(lfd);
        return;
    }
    /* 200µs 기상 지연. poll 은 짧아서 wake+elapsed 는 20ms 사이클 안이다. */
    fb_test_set_extra_wake_us(rt, 200);

    char tmpl[64];
    int saved = -1;
    int fd = -1;
    char logbuf[32768];
    logbuf[0] = '\0';
    if (capture_stderr_begin(dir, tmpl, sizeof(tmpl), &saved, &fd) != 0) {
        fprintf(stderr, "FAIL: %s (stderr capture)\n", what);
        g_fail = 1;
        fb_close(rt);
        close(lfd);
        return;
    }
    rc = fb_start(rt);
    if (rc != FB_OK) {
        capture_stderr_end(tmpl, saved, fd, logbuf, sizeof(logbuf));
        fprintf(stderr, "FAIL: %s (fb_start %s)\n", what, fb_strerror(rc));
        g_fail = 1;
        fb_close(rt);
        close(lfd);
        return;
    }
    struct timespec pause = {2, 300000000L};
    nanosleep(&pause, NULL);
    expect(fb_stop(rt) == FB_OK, "t7 jitter stop");
    if (capture_stderr_end(tmpl, saved, fd, logbuf, sizeof(logbuf)) != 0) {
        fprintf(stderr, "FAIL: %s (stderr restore)\n", what);
        g_fail = 1;
        fb_close(rt);
        close(lfd);
        return;
    }

    int summaries = count_substr(logbuf, "지터 요약");
    int misses = count_substr(logbuf, "사이클 마감 놓침");
    int old_phrase = count_substr(logbuf, "cycle 초과");
    /* 2.3초 동안 1초 창이 두 번 닫힌다. 경계에서 1~3줄. */
    if (summaries < 1 || summaries > 3) {
        fprintf(stderr, "FAIL: %s jitter summaries=%d (want 1..3) stderr:\n%s\n",
                what, summaries, logbuf);
        g_fail = 1;
    }
    if (misses != 0 || old_phrase != 0) {
        fprintf(stderr,
                "FAIL: %s deadline misses=%d old phrase=%d stderr:\n%s\n", what,
                misses, old_phrase, logbuf);
        g_fail = 1;
    }

    fb_health_t h;
    memset(&h, 0, sizeof(h));
    expect(fb_health(rt, &h) == FB_OK, "t7 jitter health");
    uint32_t overruns = h.reserved[FB_HEALTH_OVERRUN_COUNT];
    uint32_t max_delay = h.reserved[FB_HEALTH_MAX_DELAY_US];
    if (overruns < 20u || (int)overruns <= summaries) {
        fprintf(stderr,
                "FAIL: %s overrun=%u summaries=%d (overruns stay per cycle, "
                "logs do not)\n",
                what, overruns, summaries);
        g_fail = 1;
    }
    if (max_delay < 200u) {
        fprintf(stderr, "FAIL: %s max delay us=%u (want >=200)\n", what,
                max_delay);
        g_fail = 1;
    }
    fb_close(rt);
    close(lfd);
}

/*
 * A20261003-1: scale 이 있는 uint32/int32 는 native_size 가 4 다.
 * 어댑터가 돌려주는 4바이트 페이로드는 BE float32 공학값이고, 읽기는
 * native 크기와 무관하게 그 비트를 float32 로 해석해야 한다.
 */
static const char *k_scaled32 =
    "{\n"
    "  \"protocol\": \"modbus_tcp\",\n"
    "  \"device\": {\"name\": \"fb_api_scaled32\", \"role\": \"server\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"role\": \"server\", \"ip\": \"127.0.0.1\", \"port\": 15570,\n"
    "    \"unit_id\": 1, \"max_clients\": 2, \"client_timeout_ms\": 100\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"s_u32\", \"access\": \"read\",\n"
    "     \"data_type\": \"uint32\", \"scale\": 0.1,\n"
    "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40040,\n"
    "       \"byte_order\": \"big\", \"word_order\": \"abcd\"}}},\n"
    "    {\"name\": \"s_i32\", \"access\": \"read\",\n"
    "     \"data_type\": \"int32\", \"scale\": 0.1,\n"
    "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40042,\n"
    "       \"byte_order\": \"big\", \"word_order\": \"abcd\"}}}\n"
    "  ]\n"
    "}\n";

static void expect_scaled_f32_read(fb_runtime_t *rt, const char *name,
                                   const char *data_type)
{
    fb_point_info_t infos[4];
    size_t npts = 0;
    const fb_point_info_t *info = NULL;
    memset(infos, 0, sizeof(infos));
    expect(fb_list_points(rt, infos, 4, &npts) == FB_OK, "scaled32 list");
    for (size_t i = 0; i < npts; i++) {
        if (strcmp(infos[i].name, name) == 0) {
            info = &infos[i];
        }
    }
    if (!info) {
        fprintf(stderr, "FAIL: scaled %s point missing\n", data_type);
        g_fail = 1;
        return;
    }
    expect(strcmp(info->data_type, data_type) == 0, "scaled32 data_type");
    expect(info->native_type == FB_TYPE_F32, "scaled32 native_type");
    expect((info->flags & FB_POINT_F_SCALED) != 0, "scaled32 flag");
    expect(info->wire_size == 4, "scaled32 wire_size");

    int rc = fb_write_f32(rt, name, 6553.6f);
    if (rc != FB_OK) {
        fprintf(stderr, "FAIL: scaled %s write rc=%d (%s)\n", data_type, rc,
                fb_strerror(rc));
        g_fail = 1;
        return;
    }
    float got = 0.f;
    rc = fb_read_f32(rt, name, &got);
    if (rc != FB_OK || fabsf(got - 6553.6f) >= 0.01f) {
        fprintf(stderr, "FAIL: scaled %s read rc=%d got %.9g (want 6553.6)\n",
                data_type, rc, (double)got);
        g_fail = 1;
    }
}

static void test_scaled_32bit_read(const char *dir)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/scaled32.json", dir);
    expect(write_file(path, k_scaled32) == 0, "write scaled32 cfg");

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    if (rc != FB_OK || !rt) {
        fprintf(stderr, "FAIL: scaled32 open rc=%d (%s)\n", rc,
                fb_strerror(rc));
        g_fail = 1;
        return;
    }
    expect_scaled_f32_read(rt, "s_u32", "uint32");
    expect_scaled_f32_read(rt, "s_i32", "int32");
    fb_close(rt);
}

/*
 * A20261122-1: scale 이 없는 uint64/int64 포인트는 double 을 거치지 않고
 * 정확한 64비트 정수로 읽고 써야 한다 (2^53 초과 반올림 및 llround 범위 초과 방지).
 */
static const char *k_64bit_cfg =
    "{\n"
    "  \"protocol\": \"modbus_tcp\",\n"
    "  \"device\": {\"name\": \"fb_api_64bit\", \"role\": \"server\"},\n"
    "  \"cycle_ms\": 8,\n"
    "  \"protocol_params\": {\n"
    "    \"role\": \"server\", \"ip\": \"127.0.0.1\", \"port\": 15572,\n"
    "    \"unit_id\": 1, \"max_clients\": 2, \"client_timeout_ms\": 100\n"
    "  },\n"
    "  \"points\": [\n"
    "    {\"name\": \"u64_pt\", \"access\": \"read\",\n"
    "     \"data_type\": \"uint64\",\n"
    "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40100}}},\n"
    "    {\"name\": \"i64_pt\", \"access\": \"read\",\n"
    "     \"data_type\": \"int64\",\n"
    "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40110}}},\n"
    "    {\"name\": \"bool_pt\", \"access\": \"read\",\n"
    "     \"data_type\": \"bool\",\n"
    "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40120}}}\n"
    "  ]\n"
    "}\n";

static void test_64bit_int_read_write(const char *dir)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/u64_i64.json", dir);
    expect(write_file(path, k_64bit_cfg) == 0, "write 64bit cfg");

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    if (rc != FB_OK || !rt) {
        fprintf(stderr, "FAIL: 64bit open rc=%d (%s)\n", rc, fb_strerror(rc));
        g_fail = 1;
        return;
    }

    /* 1. 01..EF 를 fb_write_bytes 하고 AUTO 로 읽으면 type==FB_TYPE_U64, v.u64==0x0123456789ABCDEF */
    uint8_t raw[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    rc = fb_write_bytes(rt, "u64_pt", raw, sizeof(raw));
    expect(rc == FB_OK, "write raw u64");

    fb_value_t val;
    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_AUTO;
    rc = fb_read_point(rt, "u64_pt", &val);
    expect(rc == FB_OK, "read auto u64");
    expect(val.type == FB_TYPE_U64, "auto u64 type");
    if (val.v.u64 != 0x0123456789ABCDEFULL) {
        fprintf(stderr, "FAIL: auto u64 got 0x%016llx (want 0x0123456789ABCDEF)\n",
                (unsigned long long)val.v.u64);
        g_fail = 1;
    }

    /* 2. FF…FF 를 U64 로 읽으면 UINT64_MAX, 7F FF… 를 I64 로 읽으면 INT64_MAX */
    uint8_t all_ones[8] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    rc = fb_write_bytes(rt, "u64_pt", all_ones, sizeof(all_ones));
    expect(rc == FB_OK, "write all_ones u64");

    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_U64;
    rc = fb_read_point(rt, "u64_pt", &val);
    expect(rc == FB_OK, "read u64 max");
    if (val.v.u64 != UINT64_MAX) {
        fprintf(stderr, "FAIL: u64 max got %llu (want %llu)\n",
                (unsigned long long)val.v.u64, (unsigned long long)UINT64_MAX);
        g_fail = 1;
    }

    uint8_t i64_max_bytes[8] = {0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    rc = fb_write_bytes(rt, "i64_pt", i64_max_bytes, sizeof(i64_max_bytes));
    expect(rc == FB_OK, "write i64 max");

    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_I64;
    rc = fb_read_point(rt, "i64_pt", &val);
    expect(rc == FB_OK, "read i64 max");
    if (val.v.i64 != INT64_MAX) {
        fprintf(stderr, "FAIL: i64 max got %lld (want %lld)\n",
                (long long)val.v.i64, (long long)INT64_MAX);
        g_fail = 1;
    }

    /* 3. U64 0x0123456789ABCDEF/UINT64_MAX, I64 INT64_MAX/INT64_MIN 을 쓴 뒤 fb_read_bytes 가 정확한 BE 8바이트 */
    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_U64;
    val.v.u64 = 0x0123456789ABCDEFULL;
    rc = fb_write_point(rt, "u64_pt", &val);
    expect(rc == FB_OK, "write u64 val");

    uint8_t got_bytes[8];
    size_t got_len = 0;
    memset(got_bytes, 0, sizeof(got_bytes));
    rc = fb_read_bytes(rt, "u64_pt", got_bytes, sizeof(got_bytes), &got_len);
    expect(rc == FB_OK && got_len == 8, "read bytes u64 val");
    if (memcmp(got_bytes, raw, 8) != 0) {
        fprintf(stderr, "FAIL: bytes u64 val mismatch: got %02X %02X %02X %02X %02X %02X %02X %02X\n",
                got_bytes[0], got_bytes[1], got_bytes[2], got_bytes[3],
                got_bytes[4], got_bytes[5], got_bytes[6], got_bytes[7]);
        g_fail = 1;
    }

    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_U64;
    val.v.u64 = UINT64_MAX;
    rc = fb_write_point(rt, "u64_pt", &val);
    expect(rc == FB_OK, "write u64 UINT64_MAX");

    memset(got_bytes, 0, sizeof(got_bytes));
    rc = fb_read_bytes(rt, "u64_pt", got_bytes, sizeof(got_bytes), &got_len);
    expect(rc == FB_OK && got_len == 8, "read bytes u64 UINT64_MAX");
    if (memcmp(got_bytes, all_ones, 8) != 0) {
        fprintf(stderr, "FAIL: bytes u64 UINT64_MAX mismatch: got %02X %02X %02X %02X %02X %02X %02X %02X\n",
                got_bytes[0], got_bytes[1], got_bytes[2], got_bytes[3],
                got_bytes[4], got_bytes[5], got_bytes[6], got_bytes[7]);
        g_fail = 1;
    }

    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_I64;
    val.v.i64 = INT64_MAX;
    rc = fb_write_point(rt, "i64_pt", &val);
    expect(rc == FB_OK, "write i64 INT64_MAX");

    memset(got_bytes, 0, sizeof(got_bytes));
    rc = fb_read_bytes(rt, "i64_pt", got_bytes, sizeof(got_bytes), &got_len);
    expect(rc == FB_OK && got_len == 8, "read bytes i64 INT64_MAX");
    if (memcmp(got_bytes, i64_max_bytes, 8) != 0) {
        fprintf(stderr, "FAIL: bytes i64 INT64_MAX mismatch: got %02X %02X %02X %02X %02X %02X %02X %02X\n",
                got_bytes[0], got_bytes[1], got_bytes[2], got_bytes[3],
                got_bytes[4], got_bytes[5], got_bytes[6], got_bytes[7]);
        g_fail = 1;
    }

    uint8_t i64_min_bytes[8] = {0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_I64;
    val.v.i64 = INT64_MIN;
    rc = fb_write_point(rt, "i64_pt", &val);
    expect(rc == FB_OK, "write i64 INT64_MIN");

    memset(got_bytes, 0, sizeof(got_bytes));
    rc = fb_read_bytes(rt, "i64_pt", got_bytes, sizeof(got_bytes), &got_len);
    expect(rc == FB_OK && got_len == 8, "read bytes i64 INT64_MIN");
    if (memcmp(got_bytes, i64_min_bytes, 8) != 0) {
        fprintf(stderr, "FAIL: bytes i64 INT64_MIN mismatch: got %02X %02X %02X %02X %02X %02X %02X %02X\n",
                got_bytes[0], got_bytes[1], got_bytes[2], got_bytes[3],
                got_bytes[4], got_bytes[5], got_bytes[6], got_bytes[7]);
        g_fail = 1;
    }

    /* 4. bool 포인트에 0xFF 를 fb_write_bytes 하고 I32·U32·I64·U64 로 읽으면 모두 1 */
    uint8_t ff_byte = 0xFF;
    rc = fb_write_bytes(rt, "bool_pt", &ff_byte, sizeof(ff_byte));
    expect(rc == FB_OK, "write raw 0xFF bool");

    int32_t val_i32 = 0;
    rc = fb_read_i32(rt, "bool_pt", &val_i32);
    expect(rc == FB_OK, "read bool as i32");
    if (val_i32 != 1) {
        fprintf(stderr, "FAIL: bool as i32 got %d (want 1)\n", (int)val_i32);
        g_fail = 1;
    }

    uint32_t val_u32 = 0;
    rc = fb_read_u32(rt, "bool_pt", &val_u32);
    expect(rc == FB_OK, "read bool as u32");
    if (val_u32 != 1) {
        fprintf(stderr, "FAIL: bool as u32 got %u (want 1)\n", (unsigned int)val_u32);
        g_fail = 1;
    }

    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_I64;
    rc = fb_read_point(rt, "bool_pt", &val);
    expect(rc == FB_OK, "read bool as i64");
    if (val.v.i64 != 1) {
        fprintf(stderr, "FAIL: bool as i64 got %lld (want 1)\n", (long long)val.v.i64);
        g_fail = 1;
    }

    memset(&val, 0, sizeof(val));
    val.type = FB_TYPE_U64;
    rc = fb_read_point(rt, "bool_pt", &val);
    expect(rc == FB_OK, "read bool as u64");
    if (val.v.u64 != 1) {
        fprintf(stderr, "FAIL: bool as u64 got %llu (want 1)\n", (unsigned long long)val.v.u64);
        g_fail = 1;
    }

    fb_close(rt);
}

static double now_ms_mono(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

struct fake_plc {
    _Atomic int listen_fd;
    _Atomic int client_fd;
    int delay_ms;
    pthread_t thread;
    _Atomic int stop;
    _Atomic int fc03_count;
    double last_fc03_ms;
    double max_fc03_gap_ms;
    pthread_mutex_t stat_mu;
};

static void *fake_plc_run(void *arg)
{
    struct fake_plc *fp = (struct fake_plc *)arg;
    struct sockaddr_in caddr;
    socklen_t slen = sizeof(caddr);
    int lfd = atomic_load(&fp->listen_fd);
    if (lfd < 0) {
        return NULL;
    }
    int cfd = accept(lfd, (struct sockaddr *)&caddr, &slen);
    if (cfd < 0) {
        return NULL;
    }
    atomic_store(&fp->client_fd, cfd);
    uint8_t buf[512];
    while (!atomic_load(&fp->stop)) {
        size_t got = 0;
        while (got < 7 && !atomic_load(&fp->stop)) {
            ssize_t n = recv(cfd, buf + got, 7 - got, 0);
            if (n <= 0) {
                return NULL;
            }
            got += (size_t)n;
        }
        if (got < 7) {
            break;
        }
        uint16_t tid = (uint16_t)((buf[0] << 8) | buf[1]);
        uint16_t length = (uint16_t)((buf[4] << 8) | buf[5]);
        uint8_t unit = buf[6];
        if (length < 1 || length > 240) {
            break;
        }
        got = 0;
        while (got < (size_t)(length - 1) && !atomic_load(&fp->stop)) {
            ssize_t n = recv(cfd, buf + 7 + got,
                             (size_t)(length - 1) - got, 0);
            if (n <= 0) {
                return NULL;
            }
            got += (size_t)n;
        }
        if (got < (size_t)(length - 1)) {
            break;
        }
        uint8_t fc = buf[7];
        if (fp->delay_ms > 0) {
            struct timespec ts = {fp->delay_ms / 1000,
                                  (long)(fp->delay_ms % 1000) * 1000000L};
            nanosleep(&ts, NULL);
        }
        if (atomic_load(&fp->stop)) {
            break;
        }
        if (fc == 3) {
            pthread_mutex_lock(&fp->stat_mu);
            double now = now_ms_mono();
            if (fp->last_fc03_ms > 0.0) {
                double gap = now - fp->last_fc03_ms;
                if (gap > fp->max_fc03_gap_ms) {
                    fp->max_fc03_gap_ms = gap;
                }
            }
            fp->last_fc03_ms = now;
            pthread_mutex_unlock(&fp->stat_mu);
            atomic_fetch_add(&fp->fc03_count, 1);

            uint16_t qty = (uint16_t)((buf[10] << 8) | buf[11]);
            uint8_t rsp[512];
            uint16_t rlen = (uint16_t)(1 + 1 + 1 + 2 * qty);
            rsp[0] = (uint8_t)(tid >> 8);
            rsp[1] = (uint8_t)(tid & 0xFF);
            rsp[2] = 0;
            rsp[3] = 0;
            rsp[4] = (uint8_t)(rlen >> 8);
            rsp[5] = (uint8_t)(rlen & 0xFF);
            rsp[6] = unit;
            rsp[7] = 3;
            rsp[8] = (uint8_t)(2 * qty);
            memset(rsp + 9, 0, 2 * qty);
            if (send(cfd, rsp, 6 + rlen, MSG_NOSIGNAL) <= 0) {
                break;
            }
        } else if (fc == 6) {
            if (send(cfd, buf, 12, MSG_NOSIGNAL) <= 0) {
                break;
            }
        } else if (fc == 16) {
            uint8_t rsp[12];
            memcpy(rsp, buf, 12);
            rsp[4] = 0;
            rsp[5] = 6;
            if (send(cfd, rsp, 12, MSG_NOSIGNAL) <= 0) {
                break;
            }
        }
    }
    return NULL;
}

static int start_fake_plc(struct fake_plc *fp, int delay_ms, int *port_out)
{
    memset(fp, 0, sizeof(*fp));
    atomic_init(&fp->listen_fd, -1);
    atomic_init(&fp->client_fd, -1);
    atomic_init(&fp->stop, 0);
    atomic_init(&fp->fc03_count, 0);
    fp->delay_ms = delay_ms;
    fp->last_fc03_ms = 0.0;
    fp->max_fc03_gap_ms = 0.0;
    pthread_mutex_init(&fp->stat_mu, NULL);
    int lfd = listen_loopback(port_out);
    if (lfd < 0) {
        pthread_mutex_destroy(&fp->stat_mu);
        return -1;
    }
    atomic_store(&fp->listen_fd, lfd);
    if (pthread_create(&fp->thread, NULL, fake_plc_run, fp) != 0) {
        close(lfd);
        pthread_mutex_destroy(&fp->stat_mu);
        return -1;
    }
    return 0;
}

static void stop_fake_plc(struct fake_plc *fp)
{
    atomic_store(&fp->stop, 1);
    int cfd = atomic_load(&fp->client_fd);
    if (cfd >= 0) {
        shutdown(cfd, SHUT_RDWR);
    }
    int lfd = atomic_load(&fp->listen_fd);
    if (lfd >= 0) {
        shutdown(lfd, SHUT_RDWR);
    }
    pthread_join(fp->thread, NULL);
    cfd = atomic_load(&fp->client_fd);
    if (cfd >= 0) {
        close(cfd);
        atomic_store(&fp->client_fd, -1);
    }
    lfd = atomic_load(&fp->listen_fd);
    if (lfd >= 0) {
        close(lfd);
        atomic_store(&fp->listen_fd, -1);
    }
    pthread_mutex_destroy(&fp->stat_mu);
}

/*
 * A20261228-5: 사이클 스레드가 런타임 잠금을 쥐고 연속 폴링할 때,
 * 앱의 fb_read 가 여러 poll 동안 밀리지 않고 poll 약 1회(3*poll_ms 미만) 안에 돌아온다.
 */
static void test_app_read_starvation(const char *dir)
{
    int port = 0;
    struct fake_plc fp;
    int delay_ms = 5;
    int n_points = 10;
    if (start_fake_plc(&fp, delay_ms, &port) != 0) {
        fprintf(stderr, "FAIL: test_app_read_starvation start fake plc\n");
        g_fail = 1;
        return;
    }

    char path[256];
    snprintf(path, sizeof(path), "%s/a20261228_5_read.json", dir);
    char body[2048];
    int pos = snprintf(
        body, sizeof(body),
        "{\n"
        "  \"protocol\": \"modbus_tcp\",\n"
        "  \"device\": {\"name\": \"a20261228_5\", \"role\": \"client\"},\n"
        "  \"cycle_ms\": 8,\n"
        "  \"protocol_params\": {\n"
        "    \"role\": \"client\", \"ip\": \"127.0.0.1\", \"port\": %d,\n"
        "    \"unit_id\": 1, \"client_timeout_ms\": 500\n"
        "  },\n"
        "  \"points\": [\n",
        port);
    for (int i = 0; i < n_points; i++) {
        pos += snprintf(
            body + pos, sizeof(body) - (size_t)pos,
            "    {\"name\": \"p%d\", \"access\": \"write\", \"data_type\": \"uint16\",\n"
            "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": %d}}}%s\n",
            i, 40101 + 10 * i, (i == n_points - 1) ? "" : ",");
    }
    snprintf(body + pos, sizeof(body) - (size_t)pos, "  ]\n}\n");

    if (write_file(path, body) != 0) {
        fprintf(stderr, "FAIL: test_app_read_starvation write config\n");
        g_fail = 1;
        stop_fake_plc(&fp);
        return;
    }

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    expect(rc == FB_OK && rt != NULL, "a20261228_5 open");
    if (rc != FB_OK || !rt) {
        stop_fake_plc(&fp);
        return;
    }

    rc = fb_start(rt);
    expect(rc == FB_OK, "a20261228_5 start");

    struct timespec initial_wait = {0, 300 * 1000 * 1000L};
    nanosleep(&initial_wait, NULL);

    double poll_ms = (double)(n_points * delay_ms);
    double worst_dt = 0.0;
    double sum_dt = 0.0;
    int count = 0;
    double end_time = now_ms_mono() + 3000.0; /* 3 seconds */
    while (now_ms_mono() < end_time) {
        double t0 = now_ms_mono();
        uint32_t val = 0;
        int rrc = fb_read_u32(rt, "p0", &val);
        double dt = now_ms_mono() - t0;
        sum_dt += dt;
        if (dt > worst_dt) {
            worst_dt = dt;
        }
        count++;
        if (rrc != FB_OK) {
            fprintf(stderr, "FAIL: fb_read_u32 returned %s\n", fb_strerror(rrc));
            g_fail = 1;
            break;
        }
        struct timespec pause = {0, 3 * 1000 * 1000L};
        nanosleep(&pause, NULL);
    }

    printf("[A20261228-5] poll 약 %.0f ms, fb_read 평균 %.1f ms, 최대 %.1f ms, %d회\n",
           poll_ms, count > 0 ? (sum_dt / count) : 0, worst_dt, count);
    if (worst_dt >= 3.0 * poll_ms) {
        fprintf(stderr,
                "FAIL: [A20261228-5] fb_read 최대 %.1f ms >= 3 * poll_ms (%.0f ms)\n",
                worst_dt, poll_ms);
        g_fail = 1;
    }

    expect(fb_stop(rt) == FB_OK, "a20261228_5 stop");
    fb_close(rt);
    stop_fake_plc(&fp);
}

/*
 * A20261228-5 완료 조건: 단위 테스트로 poll 중 fb_stop 이 poll 하나 안에 돌아옴을 보인다.
 */
static void test_stop_during_poll(const char *dir)
{
    int port = 0;
    struct fake_plc fp;
    int delay_ms = 40;
    int n_points = 2; /* 1 poll = 80 ms */
    if (start_fake_plc(&fp, delay_ms, &port) != 0) {
        fprintf(stderr, "FAIL: test_stop_during_poll start fake plc\n");
        g_fail = 1;
        return;
    }

    char path[256];
    snprintf(path, sizeof(path), "%s/a20261228_5_stop.json", dir);
    char body[1024];
    snprintf(
        body, sizeof(body),
        "{\n"
        "  \"protocol\": \"modbus_tcp\",\n"
        "  \"device\": {\"name\": \"a20261228_5_stop\", \"role\": \"client\"},\n"
        "  \"cycle_ms\": 8,\n"
        "  \"protocol_params\": {\n"
        "    \"role\": \"client\", \"ip\": \"127.0.0.1\", \"port\": %d,\n"
        "    \"unit_id\": 1, \"client_timeout_ms\": 500\n"
        "  },\n"
        "  \"points\": [\n"
        "    {\"name\": \"p0\", \"access\": \"write\", \"data_type\": \"uint16\",\n"
        "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40101}}},\n"
        "    {\"name\": \"p1\", \"access\": \"write\", \"data_type\": \"uint16\",\n"
        "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40111}}}\n"
        "  ]\n"
        "}\n",
        port);

    if (write_file(path, body) != 0) {
        fprintf(stderr, "FAIL: test_stop_during_poll write config\n");
        g_fail = 1;
        stop_fake_plc(&fp);
        return;
    }

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    expect(rc == FB_OK && rt != NULL, "stop_during_poll open");
    if (rc != FB_OK || !rt) {
        stop_fake_plc(&fp);
        return;
    }

    rc = fb_start(rt);
    expect(rc == FB_OK, "stop_during_poll start");

    /* poll 중간에 fb_stop 이 불리도록 잠시 대기 */
    struct timespec wait_in_poll = {0, 40 * 1000 * 1000L};
    nanosleep(&wait_in_poll, NULL);

    double t0 = now_ms_mono();
    rc = fb_stop(rt);
    double dt = now_ms_mono() - t0;
    expect(rc == FB_OK, "stop_during_poll stop rc");
    double poll_ms = (double)(n_points * delay_ms); /* 80 ms */
    printf("[A20261228-5] poll %.0f ms 중 fb_stop 소요 %.1f ms\n", poll_ms, dt);
    if (dt > 2.0 * poll_ms + 50.0) {
        fprintf(stderr,
                "FAIL: [A20261228-5] fb_stop 소요 %.1f ms > poll 1회 (%.0f ms)\n",
                dt, poll_ms);
        g_fail = 1;
    }

    fb_close(rt);
    stop_fake_plc(&fp);
}

struct writer_arg {
    fb_runtime_t *rt;
    const char *point_name;
    _Atomic int stop;
    int writes;
};

static void *writer_thread_fn(void *arg)
{
    struct writer_arg *wa = (struct writer_arg *)arg;
    uint32_t val = 0;
    while (!atomic_load(&wa->stop)) {
        val++;
        (void)fb_write_u32(wa->rt, wa->point_name, val);
        wa->writes++;
        struct timespec pause = {0, 5 * 1000 * 1000L}; /* 5 ms 쉼 */
        nanosleep(&pause, NULL);
    }
    return NULL;
}

/*
 * A20261228-5: 앱 스레드 3개가 5 ms 간격으로 쓰는 동안에도
 * 사이클 스레드가 굶지 않고 폴링하며, 폴링 공백에 상한이 있음을 보인다.
 */
static void test_app_writes_do_not_starve_cycle(const char *dir)
{
    int port = 0;
    struct fake_plc fp;
    int delay_ms = 5; /* PLC 응답 지연 5 ms */
    int n_points = 10;
    if (start_fake_plc(&fp, delay_ms, &port) != 0) {
        fprintf(stderr, "FAIL: test_app_writes_do_not_starve_cycle start fake plc\n");
        g_fail = 1;
        return;
    }

    char path[256];
    snprintf(path, sizeof(path), "%s/a20261228_5_writes.json", dir);
    char body[2048];
    int pos = snprintf(
        body, sizeof(body),
        "{\n"
        "  \"protocol\": \"modbus_tcp\",\n"
        "  \"device\": {\"name\": \"a20261228_5_w\", \"role\": \"client\"},\n"
        "  \"cycle_ms\": 8,\n"
        "  \"protocol_params\": {\n"
        "    \"role\": \"client\", \"ip\": \"127.0.0.1\", \"port\": %d,\n"
        "    \"unit_id\": 1, \"client_timeout_ms\": 500\n"
        "  },\n"
        "  \"points\": [\n",
        port);
    for (int i = 0; i < n_points; i++) {
        pos += snprintf(
            body + pos, sizeof(body) - (size_t)pos,
            "    {\"name\": \"p%d\", \"access\": \"write\", \"data_type\": \"uint16\",\n"
            "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": %d}}}%s\n",
            i, 40101 + 10 * i, (i == n_points - 1) ? "" : ",");
    }
    snprintf(body + pos, sizeof(body) - (size_t)pos, "  ]\n}\n");

    if (write_file(path, body) != 0) {
        fprintf(stderr, "FAIL: test_app_writes_do_not_starve_cycle write config\n");
        g_fail = 1;
        stop_fake_plc(&fp);
        return;
    }

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    expect(rc == FB_OK && rt != NULL, "writes_do_not_starve open");
    if (rc != FB_OK || !rt) {
        stop_fake_plc(&fp);
        return;
    }

    rc = fb_start(rt);
    expect(rc == FB_OK, "writes_do_not_starve start");

    /* 사이클 스레드 연결 및 안정화 대기 */
    struct timespec init_wait = {0, 200 * 1000 * 1000L};
    nanosleep(&init_wait, NULL);

    /* 앱 쓰기 스레드 3개 시작 (5 ms 간격으로 쓰기) */
    struct writer_arg args[3];
    pthread_t threads[3];
    const char *pts[3] = {"p0", "p1", "p2"};
    for (int i = 0; i < 3; i++) {
        args[i].rt = rt;
        args[i].point_name = pts[i];
        atomic_init(&args[i].stop, 0);
        args[i].writes = 0;
        pthread_create(&threads[i], NULL, writer_thread_fn, &args[i]);
    }

    /* 2.0 초간 측정 */
    struct timespec run_dur = {2, 0};
    nanosleep(&run_dur, NULL);

    for (int i = 0; i < 3; i++) {
        atomic_store(&args[i].stop, 1);
    }
    for (int i = 0; i < 3; i++) {
        pthread_join(threads[i], NULL);
    }

    pthread_mutex_lock(&fp.stat_mu);
    int fc03_cnt = atomic_load(&fp.fc03_count);
    double max_gap = fp.max_fc03_gap_ms;
    pthread_mutex_unlock(&fp.stat_mu);

    printf("[A20261228-5] 쓰기 3스레드 5ms 쉼: 사이클 FC03 %d회, 최대 공백 %.1f ms (쓰기 %d/%d/%d회)\n",
           fc03_cnt, max_gap, args[0].writes, args[1].writes, args[2].writes);

    if (fc03_cnt < 20) {
        fprintf(stderr, "FAIL: [A20261228-5] 사이클 스레드 기아: FC03 %d회 < 20회\n", fc03_cnt);
        g_fail = 1;
    }
    if (max_gap > 200.0) {
        fprintf(stderr, "FAIL: [A20261228-5] 사이클 폴링 최대 공백 %.1f ms > 200 ms\n", max_gap);
        g_fail = 1;
    }

    expect(fb_stop(rt) == FB_OK, "writes_do_not_starve stop");
    fb_close(rt);
    stop_fake_plc(&fp);
}

struct run_stopper_arg {
    volatile int *stop_flag;
    int sleep_ms;
};

static void *run_stopper_fn(void *arg)
{
    struct run_stopper_arg *sa = (struct run_stopper_arg *)arg;
    struct timespec ts = {sa->sleep_ms / 1000,
                          (long)(sa->sleep_ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(sa->stop_flag, 1, __ATOMIC_RELEASE);
#else
    *sa->stop_flag = 1;
#endif
    return NULL;
}

struct run_fb_stop_arg {
    fb_runtime_t *rt;
    int sleep_ms;
};

static void *run_fb_stop_fn(void *arg)
{
    struct run_fb_stop_arg *fa = (struct run_fb_stop_arg *)arg;
    struct timespec ts = {fa->sleep_ms / 1000,
                          (long)(fa->sleep_ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
    (void)fb_stop(fa->rt);
    return NULL;
}

/*
 * A20261228-5: fb_stop 을 부른 뒤에도 fb_run 이 즉시 종료되지 않고
 * 정상적으로 사이클 루프를 도는지, 그리고 fb_run 중 fb_stop 에 의해 조기 종료되지 않는지 검증.
 */
static void test_stop_before_run(const char *dir)
{
    int port = 0;
    int lfd = listen_loopback(&port);
    if (lfd < 0 || port <= 0) {
        fprintf(stderr, "FAIL: test_stop_before_run listen\n");
        g_fail = 1;
        return;
    }
    close(lfd);

    char path[256];
    snprintf(path, sizeof(path), "%s/test_stop_run.json", dir);
    char cfg[1024];
    snprintf(
        cfg, sizeof(cfg),
        "{\n"
        "  \"protocol\": \"modbus_tcp\",\n"
        "  \"device\": {\"name\": \"stop_run_dev\", \"role\": \"server\"},\n"
        "  \"cycle_ms\": 8,\n"
        "  \"protocol_params\": {\"role\": \"server\", \"ip\": \"127.0.0.1\", \"port\": %d},\n"
        "  \"points\": [\n"
        "    {\"name\": \"p0\", \"access\": \"read\", \"data_type\": \"uint16\",\n"
        "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40001}}}\n"
        "  ]\n"
        "}\n",
        port);
    if (write_file(path, cfg) != 0) {
        fprintf(stderr, "FAIL: test_stop_before_run write config\n");
        g_fail = 1;
        return;
    }

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    expect(rc == FB_OK && rt != NULL, "stop_before_run open");
    if (rc != FB_OK || !rt) {
        return;
    }

    /* 1. fb_open -> fb_stop -> fb_run: fb_stop 이 thread_stop 플래그를 남기지 않아야 함 */
    rc = fb_stop(rt);
    expect(rc == FB_OK, "stop before run returns OK");

    volatile int stop_flag = 0;
    struct run_stopper_arg sa = {&stop_flag, 500};
    pthread_t st;
    pthread_create(&st, NULL, run_stopper_fn, &sa);

    double t0 = now_ms_mono();
    rc = fb_run(rt, &stop_flag);
    double elapsed = now_ms_mono() - t0;
    pthread_join(st, NULL);

    expect(rc == FB_OK, "fb_run returns OK");
    printf("[A20261228-5] fb_stop -> fb_run 실행 시간: %.1f ms\n", elapsed);
    if (elapsed < 350.0) {
        fprintf(stderr, "FAIL: [A20261228-5] fb_run 이 즉시 종료됨 (%.1f ms < 350 ms)\n", elapsed);
        g_fail = 1;
    }

    /* 2. fb_run 중 다른 스레드가 fb_stop 호출: fb_run 은 stop_flag 가 세워질 때까지 유지 */
    stop_flag = 0;
    sa.stop_flag = &stop_flag;
    sa.sleep_ms = 500;
    pthread_create(&st, NULL, run_stopper_fn, &sa);

    struct run_fb_stop_arg fa = {rt, 100};
    pthread_t ft;
    pthread_create(&ft, NULL, run_fb_stop_fn, &fa);

    t0 = now_ms_mono();
    rc = fb_run(rt, &stop_flag);
    double elapsed2 = now_ms_mono() - t0;
    pthread_join(ft, NULL);
    pthread_join(st, NULL);

    expect(rc == FB_OK, "fb_run returns OK after concurrent fb_stop");
    printf("[A20261228-5] fb_run 중 fb_stop 호출 시 실행 시간: %.1f ms\n", elapsed2);
    if (elapsed2 < 350.0) {
        fprintf(stderr, "FAIL: [A20261228-5] fb_run 이 fb_stop 에 의해 조기 종료됨 (%.1f ms < 350 ms)\n", elapsed2);
        g_fail = 1;
    }

    fb_close(rt);
}

struct reload_stop_arg {
    fb_runtime_t *rt;
    const char *path;
    pthread_barrier_t barrier;
    _Atomic int reload_rc;
};

static void *reload_worker_fn(void *arg)
{
    struct reload_stop_arg *ctx = (struct reload_stop_arg *)arg;
    pthread_barrier_wait(&ctx->barrier);
    int rc = fb_reload(ctx->rt, ctx->path);
    atomic_store(&ctx->reload_rc, rc);
    return NULL;
}

static int is_port_connectable(int port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return 0;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    return rc == 0;
}

/*
 * A20261228-5: Modbus 서버 역할에서 fb_reload 와 fb_stop 이 동시 실행될 때,
 * quiesce_locked 가 사이클 스레드의 poll() 복귀를 기다리지 않고 빠져나와
 * 새 세션 bind 및 복구 bind 가 EADDRINUSE 로 실패하고 포트가 닫힌 채 남는 결함 방지.
 * reload 와 fb_stop 을 0~105 µs 오프셋으로 겹쳐 500회 반복 실행하여
 * reload 가 모두 성공하고 포트 접속이 가능한지 검증.
 */
static void test_reload_during_stop(const char *dir)
{
    int port = 0;
    int lfd = listen_loopback(&port);
    if (lfd < 0 || port <= 0) {
        fprintf(stderr, "FAIL: test_reload_during_stop port\n");
        g_fail = 1;
        return;
    }
    close(lfd);

    char path[256];
    snprintf(path, sizeof(path), "%s/test_reload_stop.json", dir);
    char cfg[1024];
    snprintf(
        cfg, sizeof(cfg),
        "{\n"
        "  \"protocol\": \"modbus_tcp\",\n"
        "  \"device\": {\"name\": \"reload_stop_dev\", \"role\": \"server\"},\n"
        "  \"cycle_ms\": 8,\n"
        "  \"protocol_params\": {\"role\": \"server\", \"ip\": \"127.0.0.1\", \"port\": %d},\n"
        "  \"points\": [\n"
        "    {\"name\": \"r\", \"access\": \"read\", \"data_type\": \"uint16\",\n"
        "     \"address\": {\"modbus\": {\"type\": \"holding\", \"start\": 40001}}}\n"
        "  ]\n"
        "}\n",
        port);
    if (write_file(path, cfg) != 0) {
        fprintf(stderr, "FAIL: test_reload_during_stop write config\n");
        g_fail = 1;
        return;
    }

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    expect(rc == FB_OK && rt != NULL, "reload_during_stop open");
    if (rc != FB_OK || !rt) {
        return;
    }

    struct reload_stop_arg arg;
    arg.rt = rt;
    arg.path = path;
    if (pthread_barrier_init(&arg.barrier, NULL, 2) != 0) {
        fprintf(stderr, "FAIL: test_reload_during_stop barrier init\n");
        g_fail = 1;
        fb_close(rt);
        return;
    }

    int N = 500;
    int bad_reload = 0;
    int dead_port = 0;
    char last_err[FB_ERROR_MSG_MAX] = "";

    for (int i = 0; i < N; i++) {
        rc = fb_start(rt);
        if (rc != FB_OK) {
            fprintf(stderr, "FAIL: fb_start at iter %d: %d\n", i, rc);
            g_fail = 1;
            break;
        }
        struct timespec ts_prep = {0, 300 * 1000L}; /* 300 us */
        nanosleep(&ts_prep, NULL);

        atomic_store(&arg.reload_rc, -999);
        pthread_t t;
        pthread_create(&t, NULL, reload_worker_fn, &arg);

        pthread_barrier_wait(&arg.barrier);
        long delay_ns = (long)(i % 8) * 15 * 1000L; /* 0 ~ 105 us */
        if (delay_ns > 0) {
            struct timespec ts_delay = {0, delay_ns};
            nanosleep(&ts_delay, NULL);
        }

        fb_stop(rt);
        pthread_join(t, NULL);

        int rrc = atomic_load(&arg.reload_rc);
        if (rrc != FB_OK) {
            bad_reload++;
            if (!last_err[0]) {
                fb_health_t h;
                fb_health(rt, &h);
                snprintf(last_err, sizeof(last_err), "%s", h.last_error);
            }
            if (!is_port_connectable(port)) {
                dead_port++;
                fb_reload(rt, path);
            }
        } else {
            if (!is_port_connectable(port)) {
                dead_port++;
            }
        }
    }

    pthread_barrier_destroy(&arg.barrier);
    printf("[A20261228-5] reload 1회 + fb_stop 1회 겹침 %d번: reload 실패 %d, 그 뒤 포트 닫힘 %d (%s)\n",
           N, bad_reload, dead_port, last_err[0] ? last_err : "none");

    if (bad_reload > 0) {
        fprintf(stderr, "FAIL: [A20261228-5] fb_reload 실패 %d / %d (%s)\n",
                bad_reload, N, last_err);
        g_fail = 1;
    }
    if (dead_port > 0) {
        fprintf(stderr, "FAIL: [A20261228-5] fb_reload 뒤 포트 닫힘 %d / %d\n",
                dead_port, N);
        g_fail = 1;
    }

    fb_close(rt);
}

int main(void)
{
    expect(fb_api_version() == FB_API_VERSION, "version macro/fn");
    expect(fb_strerror(FB_OK) != NULL && fb_strerror(-999) != NULL,
           "strerror");
    expect(fb_open(NULL, NULL) == FB_ERR_INVAL, "open null");
    expect(fb_poll(NULL) == FB_ERR_INVAL, "poll null");
    expect(fb_close(NULL) == FB_OK, "close null");
    expect(fb_read_bool(NULL, "x", NULL) == FB_ERR_INVAL, "read null");

    char dir[] = "/tmp/fb_api_test_XXXXXX";
    if (!mkdtemp(dir)) {
        fprintf(stderr, "mkdtemp: %s\n", strerror(errno));
        return 1;
    }
    char path[256];
    char path2[256];
    char bad[256];
    snprintf(path, sizeof(path), "%s/ok.json", dir);
    snprintf(path2, sizeof(path2), "%s/ok2.json", dir);
    snprintf(bad, sizeof(bad), "%s/bad.json", dir);
    expect(write_file(path, k_cfg) == 0, "write cfg");
    expect(write_file(path2, k_cfg2) == 0, "write cfg2");
    expect(write_file(bad, "{not json") == 0, "write bad");
    test_config_load_error_logs(dir);

    fb_runtime_t *rt = NULL;
    int rc = fb_open(path, &rt);
    expect(rc == FB_OK && rt != NULL, "fb_open");
    if (rc != FB_OK) {
        fprintf(stderr, "open: %s\n", fb_strerror(rc));
        return 1;
    }

    expect(fb_poll(rt) == FB_OK, "poll");

    fb_health_t h;
    memset(&h, 0, sizeof(h));
    expect(fb_health(rt, &h) == FB_OK, "health");
    expect(strcmp(h.protocol, "modbus_tcp") == 0, "protocol name");
    expect(h.generation == 1, "gen 1");
    expect(h.cycle_ms == 8, "cycle");
    expect(h.connected == 1, "connected");

    size_t npts = 0;
    expect(fb_list_points(rt, NULL, 0, &npts) == FB_OK, "list count");
    expect(npts == 4, "4 points");
    fb_point_info_t infos[8];
    memset(infos, 0, sizeof(infos));
    expect(fb_list_points(rt, infos, 8, &npts) == FB_OK, "list fill");
    expect(strcmp(infos[0].name, "barcode_value") == 0, "first name");
    expect(infos[0].access == FB_ACCESS_PLC_READ, "barcode access");
    expect(infos[3].access == FB_ACCESS_PLC_WRITE, "trigger access");

    expect(fb_write_string(rt, "barcode_value", "HELLO") == FB_OK,
           "write barcode");
    char sbuf[64];
    memset(sbuf, 0, sizeof(sbuf));
    expect(fb_read_string(rt, "barcode_value", sbuf, sizeof(sbuf)) == FB_OK,
           "read barcode");
    expect(strcmp(sbuf, "HELLO") == 0, "barcode value");

    char tiny[3];
    expect(fb_read_string(rt, "barcode_value", tiny, sizeof(tiny)) ==
               FB_ERR_NOSPC,
           "string nospc");

    expect(fb_write_f32(rt, "temperature", 25.5f) == FB_OK, "write temp");
    float tf = 0;
    expect(fb_read_f32(rt, "temperature", &tf) == FB_OK, "read temp");
    expect(fabsf(tf - 25.5f) < 0.05f, "temp eng");

    expect(fb_write_u32(rt, "count", 7) == FB_OK, "write count");
    uint32_t cu = 0;
    expect(fb_read_u32(rt, "count", &cu) == FB_OK, "read count");
    expect(cu == 7, "count==7");

    expect(fb_write_bool(rt, "trigger", 1) == FB_ERR_PERM, "write trigger perm");
    int tr = 0;
    expect(fb_read_bool(rt, "trigger", &tr) == FB_OK, "read trigger");

    expect(fb_read_u32(rt, "no_such", &cu) == FB_ERR_NOENT, "noent");
    expect(fb_write_string(rt, "count", "x") == FB_ERR_TYPE, "type");

    uint32_t gen = h.generation;
    expect(fb_reload(rt, bad) != FB_OK, "reload bad");
    memset(&h, 0, sizeof(h));
    expect(fb_health(rt, &h) == FB_OK, "health after bad reload");
    expect(h.generation == gen, "gen unchanged");
    memset(sbuf, 0, sizeof(sbuf));
    expect(fb_read_string(rt, "barcode_value", sbuf, sizeof(sbuf)) == FB_OK &&
               strcmp(sbuf, "HELLO") == 0,
           "old session intact");

    expect(fb_reload(rt, path2) == FB_OK, "reload ok");
    memset(&h, 0, sizeof(h));
    expect(fb_health(rt, &h) == FB_OK, "health after reload");
    expect(h.generation == gen + 1, "gen bumped");
    expect(strcmp(h.device_name, "fb_api_test_reloaded") == 0, "new device");
    npts = 0;
    expect(fb_list_points(rt, NULL, 0, &npts) == FB_OK && npts == 2,
           "reloaded points");
    expect(fb_read_u32(rt, "temperature", &cu) == FB_ERR_NOENT,
           "dropped point");

    expect(fb_start(rt) == FB_OK, "start thread");
    expect(fb_start(rt) == FB_ERR_STATE, "start twice");
    expect(fb_stop(rt) == FB_OK, "stop thread");

    fb_close(rt);

    /* A20261003-1: scale uint32/int32 의 4바이트 BE float32 읽기. */
    test_scaled_32bit_read(dir);

    /* A20261122-1: 64비트 정수 포인트(uint64/int64) double 경유 없는 정확한 변환. */
    test_64bit_int_read_write(dir);

    /* T7: 9ms poll_cycle → 마감 놓침 경고 + fb_health 최대 지연 µs.
     * 지터 기준을 1s 로 올려도 마감 놓침은 남고, 지터 초과 횟수는 0 이다. */
    if (FB_API_VERSION_MINOR < 1) {
        fprintf(stderr, "FAIL: FB_API_VERSION_MINOR=%d (want >=1)\n",
                FB_API_VERSION_MINOR);
        g_fail = 1;
    }
    test_cycle_delay_us(dir, 100, 1, "t7 deadline miss at 100us");
    test_cycle_delay_us(dir, 1000000, 0, "t7 deadline miss, jitter threshold 1s");
    test_jitter_summary_rate(dir);

    /* A20261228-5: 사이클 스레드 poll 중 앱 API(fb_read, fb_stop)의 대기 시간 상한 */
    test_app_read_starvation(dir);
    test_stop_during_poll(dir);
    test_app_writes_do_not_starve_cycle(dir);
    test_stop_before_run(dir);
    test_reload_during_stop(dir);

    if (g_fail) {
        fprintf(stderr, "test_fb_api: FAILED\n");
        return 1;
    }
    printf("test_fb_api: OK\n");
    return 0;
}
