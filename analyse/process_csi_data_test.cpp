/*
 * TEST RUNNER: process_csi_data_test
 *
 * Poisoned around the call: the app stand-in and the csi device data stand-in (exactly sta_mac long) past their sizes.  Sessions are heap blocks (redzones).  check() compares the published
 * sessions and every client's last_publish_time (and the rest of each session) with an independent model working in microseconds.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mpc.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mpc_app_buf[sizeof(wifi_app_t)], MPC_PAD);
    op(&mpc_dev_buf[sizeof(wifi_csi_dev_t)], MPC_PAD);
}

static int check(const mpc_case_t *tc, const csi_session_t before[MPC_MAXS], const int have[MPC_MAXS])
{
    int ok = 1, epub[4], ne = 0;
    csi_session_t exp[MPC_MAXS]; memcpy(exp, before, sizeof(exp));
    unsigned char sta[6] = { 0xAA, (unsigned char)tc->tbase, 0, 0, 0, (unsigned char)tc->tidx };
    if (!tc->app_null && !tc->queue_null && !tc->dev_null)
        for (int i = 0; i < MPC_MAXS; i++) {
            if (!have[i] || i == tc->null_entry) continue;
            const csi_session_t *c = &before[i];
            if (!(c->enable && c->subscribed && !tc->paused)) continue;
            int j, found = 0;
            for (j = 0; j < c->no_of_mac; j++) if (c->mac_is_connected[j] && memcmp(sta, c->mac_list[j], 6) == 0) { found = 1; break; }
            if (!found) continue;
            long long now = (long long)MPC_NOW_SEC * 1000000LL;
            long long last = (long long)c->last_publish_time[j].tv_sec * 1000000LL + c->last_publish_time[j].tv_usec;
            long long margin_us = (long long)(c->csi_time_interval - 50) * 1000LL;
            if (c->csi_time_interval == 100 || now > last + margin_us) {
                epub[ne++] = c->csi_sess_number;
                exp[i].last_publish_time[j].tv_sec = MPC_NOW_SEC; exp[i].last_publish_time[j].tv_usec = 0;
            }
        }
    if (mpc_npub != ne) { printf("    %d publishes, expected %d\n", mpc_npub, ne); ok = 0; }
    else for (int k = 0; k < ne; k++) {
        if (mpc_pub_sess[k] != epub[k]) { printf("    publish #%d session %d, expected %d\n", k, mpc_pub_sess[k], epub[k]); ok = 0; }
        if (mpc_pub_dev[k] != (void *)mpc_dev_buf) { printf("    publish #%d got a different device data pointer\n", k); ok = 0; }
    }
    for (int i = 0; i < MPC_MAXS; i++)
        if (have[i] && memcmp(mpc_sess[i], &exp[i], sizeof(csi_session_t)) != 0) { printf("    session %d differs from the expected state (last_publish_time or another field)\n", i + 1); ok = 0; }
    return ok;
}

extern "C" void run_all_tests_process_csi_data(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mpc_suite[i].test_name != NULL; i++) {
        mpc_case_t *tc = &mpc_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_process_csi_data_input(tc);
        csi_session_t before[MPC_MAXS]; int have[MPC_MAXS];
        memset(before, 0, sizeof(before));
        for (int k = 0; k < MPC_MAXS; k++) { have[k] = mpc_sess[k] != NULL; if (have[k]) memcpy(&before[k], mpc_sess[k], sizeof(csi_session_t)); }
        poison(1);
        mpc_call(tc->app_null ? NULL : (wifi_app_t *)mpc_app_buf, tc->dev_null ? NULL : (wifi_csi_dev_t *)mpc_dev_buf);
        poison(0);
        int ok = check(tc, before, have);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\nprocess_csi_data: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
