/*
 * TEST RUNNER: off_chan_scan_init_test
 *
 * Poisoned around the call: the manager, controller, app and radio operation stand-ins past their sizes (2048 bytes each).  countryStr[64] is an internal array (stack redzone) and the country table
 * is a global array (global redzones).  check() replays the intended behaviour in an independent model (see the construct file) and compares status, the stored RFC flag, scan period, scheduler id
 * and the recorded scheduler / monitor calls.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "moc.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&moc_mgr_buf[sizeof(wifi_mgr_t)], MOC_PAD); op(&moc_ctrl_buf[sizeof(wifi_ctrl_t)], MOC_PAD);
    op(&moc_app_buf[sizeof(wifi_app_t)], MOC_PAD); op(&moc_oper_buf[sizeof(wifi_radio_operationParam_t)], MOC_PAD);
}

static int check(const moc_case_t *tc, int ret)
{
    int ok = 1, eret = 0, ncalls = 0; char ec[4][96];
    wifi_app_t *a = (wifi_app_t *)moc_app_buf;
    int erfc = 0, ecurr = tc->curr, esched = tc->sched, touched = 0;
    if (tc->idx >= MAX_NUM_RADIOS || tc->mgr_null || tc->ctrl_null) eret = -1;
    else {
        touched = 1; erfc = tc->rfc;
        int is5 = (tc->band == 2 || tc->band == 4 || tc->band == 8);
        int skip = 0;
        if (!is5) eret = 0;
        else if (!tc->rfc || tc->tscan == 0 || tc->nscan == 0 || tc->tidle == 0) skip = 1;
        else if (tc->oper_null) eret = -1;
        else if (tc->cc < 0 || tc->cc >= MOC_NCC) eret = -1;
        else {
            const char *cs = wifiCountryMapMembers[tc->cc].countryStr;
            int dfs = tc->dfs || tc->dfsboot;
            if (dfs && strncmp(cs, "US", 2) && strncmp(cs, "CA", 2) && strncmp(cs, "GB", 2)) skip = 1;     /* comment: not US, CA or GB -> no scan */
            else if (tc->push_ret != 0) { snprintf(ec[ncalls++], 96, "PUSH:%d:%u", (int)mon_stats_request_state_start, tc->idx); eret = -1; }
            else { snprintf(ec[ncalls++], 96, "PUSH:%d:%u", (int)mon_stats_request_state_start, tc->idx); if (tc->sched != 0) { snprintf(ec[ncalls++], 96, "CANCEL:%d", tc->sched); esched = 0; } }
        }
        if (skip) {
            ecurr = (tc->curr != (int)tc->nscan && tc->nscan != 0) ? (int)tc->nscan : 10800;
            if (tc->sched == 0) { snprintf(ec[ncalls++], 96, "ADD:%u", (unsigned)(ecurr * 1000)); snprintf(ec[ncalls++], 96, "PUSH:%d:%u", (int)mon_stats_request_state_stop, tc->idx); esched = MOC_SCHED_ID; }
        }
    }
    if (ret != eret) { printf("    status %d, expected %d\n", ret, eret); ok = 0; }
    if (moc_ncalls != ncalls) { printf("    %d scheduler/monitor calls, expected %d\n", moc_ncalls, ncalls); ok = 0; }
    else for (int k = 0; k < ncalls; k++) if (strcmp(moc_calls[k], ec[k]) != 0) { printf("    call #%d '%s', expected '%s'\n", k, moc_calls[k], ec[k]); ok = 0; }
    if (tc->idx < MAX_NUM_RADIOS) {
        off_channel_param_t *c = &a->data.u.ocs[tc->idx];
        if (touched && (int)c->off_scan_rfc != erfc) { printf("    off_scan_rfc %d, expected %d\n", c->off_scan_rfc, erfc); ok = 0; }
        if (!touched && c->off_scan_rfc != 0) { printf("    configuration touched although the call was rejected\n"); ok = 0; }
        if (c->curr_off_channel_scan_period != ecurr) { printf("    scan period %d, expected %d\n", c->curr_off_channel_scan_period, ecurr); ok = 0; }
        if (c->ocs_scheduler_id != esched) { printf("    scheduler id %d, expected %d\n", c->ocs_scheduler_id, esched); ok = 0; }
    }
    return ok;
}

extern "C" void run_all_tests_off_chan_scan_init(void)
{
    int n = 0, pass = 0;
    for (int i = 0; moc_suite[i].test_name != NULL; i++) {
        moc_case_t *tc = &moc_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_off_chan_scan_init_input(tc);
        poison(1);
        int ret = moc_call(tc->idx);
        poison(0);
        int ok = check(tc, ret);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\noff_chan_scan_init: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
