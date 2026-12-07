/*
 * TEST RUNNER: memwraptool_event_webconfig_set_data_test
 *
 * Poisoned around the call: the apps / subdoc / rfc stand-ins past their sizes and the cmd slot past 256 (the handler writes cmd through the
 * redirected snprintf into that slot).  cmd[256] itself is internal (auto-guarded by ASan).  check() compares the return value, the application
 * state, the script calls (killall x2 / Heapwalkcheckrss.sh with the five settings as unsigned decimals) and the allocation balance with an
 * independent reference model written from the intended behaviour.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mwt.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mwt_apps_buf[sizeof(wifi_app_t)], MWT_PAD);
    op(&mwt_doc_buf[sizeof(webconfig_subdoc_data_t)], MWT_PAD);
    op(&mwt_rfc_buf[sizeof(wifi_rfc_dml_parameters_t)], MWT_PAD);
    op(&mwt_cmd_slot[MWT_CMD_SZ], MWT_PAD);
}

static int check(const mwt_case_t *tc, int ret)
{
    wifi_app_t *apps = (wifi_app_t *)mwt_apps_buf;
    memwraptool_config_t *a = &apps->data.u.memwraptool;
    unsigned int e[5]; bool ee = tc->old_en; int eret = 0, esys = 0; char ecmd[MWT_CMD_SZ] = "";
    memcpy(e, tc->old_v, sizeof(e));
    if (tc->type == 1) {
        if (tc->malloc_fail) eret = -1;
        else {
            for (int i = 0; i < 4; i++) e[i] = tc->new_v[i];   /* check, threshold, maxlimit, duration are stored first */
            if (tc->old_v[4] != tc->new_v[4]) {
                if (tc->new_v[3] < tc->new_v[4]) eret = -1; else e[4] = tc->new_v[4];
            }
            if (eret == 0 && tc->old_en != tc->new_en) {
                if (tc->new_en) {
                    if (!tc->rfc) eret = -1;
                    else {
                        snprintf(ecmd, sizeof(ecmd), "/usr/ccsp/wifi/Heapwalkcheckrss.sh %u %u %u %u %u &",
                                 tc->new_v[0], tc->new_v[1], tc->new_v[2], tc->new_v[3], tc->new_v[4]);
                        esys = 1; ee = true;
                    }
                } else { esys = 2; ee = false; }
            }
        }
    }
    int ok = 1;
    if (ret != eret) { printf("    return %d, expected %d\n", ret, eret); ok = 0; }
    if (a->rss_check_interval != e[0] || a->rss_threshold != e[1] || a->rss_maxlimit != e[2] ||
        a->heapwalk_duration != e[3] || a->heapwalk_interval != e[4] || a->enable != ee) {
        printf("    state chk=%u thr=%u max=%u dur=%u int=%u en=%d, expected %u %u %u %u %u %d\n",
               a->rss_check_interval, a->rss_threshold, a->rss_maxlimit, a->heapwalk_duration, a->heapwalk_interval,
               a->enable, e[0], e[1], e[2], e[3], e[4], ee);
        ok = 0;
    }
    if (mwt_sys_calls != esys) { printf("    script calls %d, expected %d\n", mwt_sys_calls, esys); ok = 0; }
    else if (esys == 1 && strcmp(mwt_sys_cmd[0], ecmd) != 0) {
        printf("    command \"%s\"\n    expected \"%s\"\n", mwt_sys_cmd[0], ecmd); ok = 0;
    } else if (esys == 2 && (strcmp(mwt_sys_cmd[0], "killall Heapwalkcheckrss.sh") || strcmp(mwt_sys_cmd[1], "killall HeapwalkField.sh"))) {
        printf("    kill commands wrong\n"); ok = 0;
    }
    if (mwt_allocs != mwt_frees) { printf("    allocations %d, frees %d\n", mwt_allocs, mwt_frees); ok = 0; }
    if (mwt_cmd_len >= MWT_CMD_SZ) { printf("    cmd length %zu\n", mwt_cmd_len); ok = 0; }
    return ok;
}

int test_memwraptool_event_webconfig_set_data(const mwt_case_t *tc)
{
    poison(1);
    int ret = mwt_call((wifi_app_t *)mwt_apps_buf, mwt_doc_buf);
    poison(0);
    return check(tc, ret);
}

extern "C" void run_all_tests_memwraptool_event_webconfig_set_data(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mwt_suite[i].test_name != NULL; i++) {
        mwt_case_t *test = &mwt_suite[i];
        printf("--- Running Test: %s ---\n", test->test_name);
        construct_memwraptool_event_webconfig_set_data_input(test);
        int ok = test_memwraptool_event_webconfig_set_data(test);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\nmemwraptool_event_webconfig_set_data: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
