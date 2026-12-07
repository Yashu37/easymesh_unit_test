/*
 * TEST RUNNER: memwraptool_monitor_done_event_test
 *
 * Poisoned around the call: the apps / rfc stand-ins past their sizes and the cmd slot past 256 (the handler writes cmd through the redirected
 * snprintf into that slot).  cmd[256] itself is internal (auto-guarded by ASan).  check() compares the return value and the script call
 * (count and command line, settings as unsigned decimals) with an independent reference model.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mmd.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mmd_apps_buf[sizeof(wifi_app_t)], MMD_PAD);
    op(&mmd_rfc_buf[sizeof(wifi_rfc_dml_parameters_t)], MMD_PAD);
    op(&mmd_cmd_slot[MMD_CMD_SZ], MMD_PAD);
}

static int check(const mmd_case_t *tc, int ret)
{
    int eret = 0, ecalls = 0; char ecmd[MMD_CMD_SZ] = "";
    if (!tc->rfc) eret = -1;
    else {
        snprintf(ecmd, sizeof(ecmd), "/usr/ccsp/wifi/Heapwalkcheckrss.sh %u %u %u %u %u &", tc->v[0], tc->v[1], tc->v[2], tc->v[3], tc->v[4]);
        ecalls = 1;
        eret = tc->sys_ret == 0 ? 0 : -1;
    }
    int ok = 1;
    if (ret != eret) { printf("    return %d, expected %d\n", ret, eret); ok = 0; }
    if (mmd_sys_calls != ecalls) { printf("    script calls %d, expected %d\n", mmd_sys_calls, ecalls); ok = 0; }
    else if (ecalls && strcmp(mmd_sys_cmd, ecmd) != 0) { printf("    command \"%s\"\n    expected \"%s\"\n", mmd_sys_cmd, ecmd); ok = 0; }
    if (mmd_cmd_len >= MMD_CMD_SZ) { printf("    cmd length %zu\n", mmd_cmd_len); ok = 0; }
    return ok;
}

int test_memwraptool_monitor_done_event(const mmd_case_t *tc)
{
    poison(1);
    int ret = mmd_call((wifi_app_t *)mmd_apps_buf);
    poison(0);
    return check(tc, ret);
}

extern "C" void run_all_tests_memwraptool_monitor_done_event(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mmd_suite[i].test_name != NULL; i++) {
        mmd_case_t *test = &mmd_suite[i];
        printf("--- Running Test: %s ---\n", test->test_name);
        construct_memwraptool_monitor_done_event_input(test);
        int ok = test_memwraptool_monitor_done_event(test);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\nmemwraptool_monitor_done_event: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
