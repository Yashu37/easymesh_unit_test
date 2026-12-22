/*
 * TEST RUNNER: eventHandler_test
 *
 * Poisoned around the call: the event name buffer past its NUL and the autoPublish slot past the bool.  tmp[128] is an internal array (ASan stack redzone).
 * check() compares status, *autoPublish, the recorded interval / subscription calls and the log line with an independent model.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <sanitizer/asan_interface.h>
#include "mev.h"

static void poison(int on, size_t nlen)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mev_name[nlen + 1], MEV_NAME - (nlen + 1));
    op(&mev_auto_buf[1], 15 + MEV_PAD);
}

static int check(const mev_case_t *tc, int ret)
{
    int ok = 1, eret, ecalls = 0, esess = 0, has_idx = 0, idx = 0;
    if (tc->name == NULL || tc->auto_null) {      /* NULL argument: rejected with invalid_input, nothing else happens */
        if (ret != bus_error_invalid_input) { printf("    status %d, expected %d for a NULL argument\n", ret, bus_error_invalid_input); ok = 0; }
        if (mev_ncalls != 0) { printf("    calls made for a NULL argument\n"); ok = 0; }
        return ok;
    }
    char ekind = 'S'; const char *pre = "Device.WiFi.X_RDK_CSI.";
    if (strncmp(tc->name, pre, strlen(pre)) == 0) {
        const char *q = tc->name + strlen(pre); char *e;
        errno = 0;
        long v = isdigit((unsigned char)*q) ? strtol(q, &e, 10) : 0;
        if (isdigit((unsigned char)*q) && errno != ERANGE && v >= 1 && v <= INT_MAX && strcmp(e, ".data") == 0) { has_idx = 1; idx = (int)v; }   /* the whole name must be prefix + digits 1..INT_MAX + ".data" */
    }
    int sub = -1; for (int i = 0; i < MEV_MAXS; i++) if (tc->s[i].present && tc->s[i].num == idx) sub = tc->s[i].subscribed;
    if (!has_idx) { eret = -1; }
    else if (tc->action == 1) { eret = 0; ecalls = 1; ekind = 'C'; esess = idx; }
    else if (tc->interval > 30000 || tc->interval < 100 || sub == 1) { eret = bus_error_general; ekind = 'F'; esess = idx; }
    else { eret = 0; ecalls = 2; ekind = 'S'; esess = idx; }
    if (!has_idx) { if (ret == bus_error_success) { printf("    status success for a name without a session index\n"); ok = 0; } }
    else if (ret != eret) { printf("    status %d, expected %d\n", ret, eret); ok = 0; }
    if (mev_auto_buf[0] != 0) { printf("    autoPublish not cleared\n"); ok = 0; }
    if (mev_ncalls != ecalls) { printf("    %d interval/subscription calls, expected %d\n", mev_ncalls, ecalls); ok = 0; }
    else if (ecalls == 2) {
        if (!(mev_calls[0] == 'I' && mev_call_a[0] == tc->interval && mev_call_b[0] == esess && mev_calls[1] == 'E' && mev_call_a[1] == 1 && mev_call_b[1] == esess)) { printf("    call sequence/arguments wrong\n"); ok = 0; }
    } else if (ecalls == 1) {
        if (!(mev_calls[0] == 'E' && mev_call_a[0] == 0 && mev_call_b[0] == esess)) { printf("    unsubscribe call wrong\n"); ok = 0; }
    }
    if (has_idx) {
        char want[64]; snprintf(want, sizeof(want), "WiFi_CSI_Subscription%s %d", ekind == 'F' ? "Failed" : ekind == 'C' ? "Cancelled" : "Started", esess);
        if (!strstr(mev_log, want)) { printf("    log '%s' lacks '%s'\n", mev_log, want); ok = 0; }
    }
    return ok;
}

extern "C" void run_all_tests_eventHandler(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mev_suite[i].test_name != NULL; i++) {
        mev_case_t *tc = &mev_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_eventHandler_input(tc);
        size_t nlen = strlen(mev_name);
        poison(1, nlen);
        int ret = mev_call(tc->name ? mev_name : NULL, tc->action, tc->interval, tc->auto_null ? NULL : (bool *)mev_auto_buf);
        poison(0, nlen);
        int ok = check(tc, ret);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\neventHandler: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
