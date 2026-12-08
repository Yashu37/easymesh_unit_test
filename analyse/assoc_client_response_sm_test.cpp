/*
 * TEST RUNNER: assoc_client_response_sm_test
 *
 * Poisoned around the call: the provider response and the wifi manager stand-in past their sizes.  vap_name[32] is an internal array (stack redzone); client_assoc_stats and the stat buffer are
 * exact-size heap blocks (redzones).  check() replays the intended behaviour in an independent model on a snapshot of the whole stats block and compares the whole block afterwards, plus the
 * status and the recorded handle_ready_client_stats call.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mas.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mas_resp_buf[sizeof(wifi_provider_response_t)], MAS_PAD);
    op(&mas_mgr_buf[sizeof(wifi_mgr_t)], MAS_PAD);
}

static int check(const mas_case_t *tc, int ret, const unsigned char *snap, size_t blk)
{
    int ok = 1, eret = 0, eready = 0; unsigned emask = 0;
    unsigned char *exp = (unsigned char *)malloc(blk);
    if (snap) memcpy(exp, snap, blk);
    wifi_mgr_t *m = (wifi_mgr_t *)mas_mgr_buf; wifi_platform_property_t *p = &m->hal_cap.wifi_prop;
    client_assoc_stats_t *E = (client_assoc_stats_t *)exp;
    if (tc->resp_null || tc->mgr_null || tc->stats_null) eret = -1;
    else if (tc->radio >= MAX_NUM_RADIOS) eret = -1;
    else if (tc->vap_index >= 32) eret = -1;
    else if (tc->stat_n > BSS_MAX_NUM_STATIONS) eret = -1;
    else if (tc->stat_ptr_null && tc->stat_n > 0) eret = -1;
    else {
        int pos = -1; for (int i = 0; i < MAX_NUM_RADIOS * MAX_NUM_VAP_PER_RADIO; i++) if (p->interface_map[i].index == tc->vap_index) { pos = i; break; }
        if (pos < 0) eret = -1;
        else {
            int ai = -1; for (int j = 0; j <= pos; j++) if (p->interface_map[j].rdk_radio_index == p->interface_map[pos].rdk_radio_index) ai++;
            if (ai < 0 || ai >= MAX_NUM_VAP_PER_RADIO) eret = -1;
            else {
                client_assoc_data_t *d = &E[tc->radio].client_assoc_data[ai];
                memset(d->assoc_stats, 0, sizeof(d->assoc_stats));
                if (tc->stat_n > 0) memcpy(d->assoc_stats, mas_stat_buf, (size_t)tc->stat_n * sizeof(sta_data_t));
                d->stat_array_size = tc->stat_n;
                E[tc->radio].assoc_stats_vap_presence_mask |= (1u << tc->vap_index);
                if (E[tc->radio].assoc_stats_vap_presence_mask == E[tc->radio].req_stats_vap_mask) { eready = 1; emask = E[tc->radio].assoc_stats_vap_presence_mask; E[tc->radio].assoc_stats_vap_presence_mask = 0; }
            }
        }
    }
    if (ret != eret) { printf("    status %d, expected %d\n", ret, eret); ok = 0; }
    if (mas_nready != eready) { printf("    %d handle_ready_client_stats calls, expected %d\n", mas_nready, eready); ok = 0; }
    else if (eready) {
        client_assoc_stats_t *S = *mas_stats_slot();
        if (mas_ready_stats[0] != (void *)S[tc->radio].client_assoc_data || mas_ready_num[0] != MAX_NUM_VAP_PER_RADIO || mas_ready_mask[0] != emask || mas_ready_radio[0] != tc->radio) { printf("    handle_ready_client_stats arguments wrong (mask %#x expected %#x)\n", mas_ready_mask[0], emask); ok = 0; }
    }
    if (snap && *mas_stats_slot() && memcmp(*mas_stats_slot(), exp, blk) != 0) {
        size_t off = 0; while (off < blk && ((unsigned char *)*mas_stats_slot())[off] == exp[off]) off++;
        printf("    client_assoc_stats differs from the expected state (first difference at byte %zu = radio %zu)\n", off, off / sizeof(client_assoc_stats_t)); ok = 0;
    }
    free(exp);
    return ok;
}

extern "C" void run_all_tests_assoc_client_response_sm(void)
{
    int n = 0, pass = 0;
    const size_t blk = MAX_NUM_RADIOS * sizeof(client_assoc_stats_t);
    for (int i = 0; mas_suite[i].test_name != NULL; i++) {
        mas_case_t *tc = &mas_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_assoc_client_response_sm_input(tc);
        unsigned char *snap = NULL; if (*mas_stats_slot()) { snap = (unsigned char *)malloc(blk); memcpy(snap, *mas_stats_slot(), blk); }
        poison(1);
        int ret = mas_call(tc->resp_null ? NULL : (wifi_provider_response_t *)mas_resp_buf);
        poison(0);
        int ok = check(tc, ret, snap, blk);
        free(snap); mas_free_inputs();
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\nassoc_client_response (sm): %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
