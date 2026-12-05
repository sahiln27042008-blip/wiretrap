#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>

// WireTrap LD_PRELOAD clock skew shim for Linux containers.
// Supports both static WIRETRAP_CLOCK_SKEW_MS and live WIRETRAP_CLOCK_SKEW_FILE
// so the WireTrap Web UI slider can adjust clock drift without restarting containers.
static long long get_skew_ms(void) {
    const char *file = getenv("WIRETRAP_CLOCK_SKEW_FILE");
    if (file && *file) {
        FILE *f = fopen(file, "r");
        if (f) {
            char buf[64];
            if (fgets(buf, sizeof(buf), f)) {
                fclose(f);
                return atoll(buf);
            }
            fclose(f);
        }
    }
    const char *env = getenv("WIRETRAP_CLOCK_SKEW_MS");
    if (!env || !*env) return 0;
    return atoll(env);
}

static void apply_skew_timespec(struct timespec *tp) {
    long long skew = get_skew_ms();
    if (skew == 0 || !tp) return;
    long long ns = (long long)tp->tv_sec * 1000000000LL + tp->tv_nsec + skew * 1000000LL;
    if (ns < 0) ns = 0;
    tp->tv_sec = (time_t)(ns / 1000000000LL);
    tp->tv_nsec = (long)(ns % 1000000000LL);
}

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    static int (*real_clock_gettime)(clockid_t, struct timespec *) = NULL;
    if (!real_clock_gettime) {
        real_clock_gettime = dlsym(RTLD_NEXT, "clock_gettime");
    }
    int rc = real_clock_gettime(clk_id, tp);
    if (rc == 0 && (clk_id == CLOCK_REALTIME || clk_id == CLOCK_MONOTONIC)) {
        apply_skew_timespec(tp);
    }
    return rc;
}

int gettimeofday(struct timeval *tv, void *tz) {
    static int (*real_gettimeofday)(struct timeval *, void *) = NULL;
    if (!real_gettimeofday) {
        real_gettimeofday = dlsym(RTLD_NEXT, "gettimeofday");
    }
    int rc = real_gettimeofday(tv, tz);
    if (rc == 0 && tv) {
        long long skew = get_skew_ms();
        long long us = (long long)tv->tv_sec * 1000000LL + tv->tv_usec + skew * 1000LL;
        if (us < 0) us = 0;
        tv->tv_sec = (time_t)(us / 1000000LL);
        tv->tv_usec = (suseconds_t)(us % 1000000LL);
    }
    return rc;
}
