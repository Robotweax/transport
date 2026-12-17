/* SPDX-License-Identifier: MIT
 * Test-only LD_PRELOAD interposer for Linux: shifts CLOCK_REALTIME and
 * gettimeofday by ROBOTWEAX_WALL_CLOCK_OFFSET_SECONDS (default +90000 s = +25 h)
 * while leaving CLOCK_MONOTONIC untouched (equivalent to libfaketime with
 * FAKETIME_DONT_FAKE_MONOTONIC=1). Never installed.
 */
#define _GNU_SOURCE

#include <dlfcn.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>

static long long wall_clock_offset_seconds(void)
{
    const char* raw = getenv("ROBOTWEAX_WALL_CLOCK_OFFSET_SECONDS");
    if (raw == NULL || raw[0] == '\0') {
        return 90000LL;
    }
    return strtoll(raw, NULL, 10);
}

int robotweax_wall_clock_offset_active(void)
{
    return wall_clock_offset_seconds() != 0 ? 1 : 0;
}

int clock_gettime(clockid_t clk_id, struct timespec* tp)
{
    typedef int (*clock_gettime_fn)(clockid_t, struct timespec*);
    static clock_gettime_fn real_clock_gettime = NULL;
    if (real_clock_gettime == NULL) {
        real_clock_gettime =
            (clock_gettime_fn)dlsym(RTLD_NEXT, "clock_gettime");
    }
    int rc = real_clock_gettime(clk_id, tp);
    if (rc == 0 && tp != NULL
        && (clk_id == CLOCK_REALTIME
#ifdef CLOCK_REALTIME_COARSE
            || clk_id == CLOCK_REALTIME_COARSE
#endif
            )) {
        tp->tv_sec += (time_t)wall_clock_offset_seconds();
    }
    return rc;
}

int gettimeofday(struct timeval* tv, void* tz)
{
    typedef int (*gettimeofday_fn)(struct timeval*, void*);
    static gettimeofday_fn real_gettimeofday = NULL;
    if (real_gettimeofday == NULL) {
        real_gettimeofday = (gettimeofday_fn)dlsym(RTLD_NEXT, "gettimeofday");
    }
    int rc = real_gettimeofday(tv, tz);
    if (rc == 0 && tv != NULL) {
        tv->tv_sec += (time_t)wall_clock_offset_seconds();
    }
    return rc;
}
