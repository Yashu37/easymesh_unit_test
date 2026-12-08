/*
 * TEST RUNNER: client_sample_add_test
 *
 * Poisoned around the call: the cache struct, the ssid_t array (past 32 bytes), the if_name_t array (past 16), the wifi_associated_dev3_t, the sm_client_conn_t and the wifi manager stand-in past their
 * sizes.  Heap blocks of the handler chain (client, key, hash element, queue element, sample) are exact-size mallocs with ASan redzones; a freed client is poisoned by ASan itself.  check() replays
 * the intended behaviour in an independent model: status, the clients in the cache (count, id "<mac>_<vap %08x>"), the sample list of the target client (count, tail sample mac / bytes_tx, is_updated);
 * afterwards the cache is cleaned and anything still allocated (orphan client / key / sample) is reported as a leak.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mca.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mca_ssid_buf[sizeof(ssid_t)], MCA_PAD);
    op(&mca_if_buf[sizeof(if_name_t)], MCA_PAD);
    op(&mca_dev_buf[sizeof(wifi_associated_dev3_t)], MCA_PAD);
    op(&mca_conn_buf[sizeof(sm_client_conn_t)], MCA_PAD);
    op(&mca_mgr_buf[sizeof(wifi_mgr_t)], MCA_PAD);
    op(&mca_cache_buf[sizeof(sm_client_cache_t)], MCA_PAD);
}

static void set_dev(const mca_case_t *tc, int client, unsigned long bytes)
{
    wifi_associated_dev3_t *d = (wifi_associated_dev3_t *)mca_dev_buf; memset(d, 0, sizeof(*d));
    if (client < 0) { if (tc->mac == 1) memset(d->cli_MACAddress, 0, 6); else if (tc->mac == 2) memset(d->cli_MACAddress, 0xff, 6); else { unsigned char m[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 }; memcpy(d->cli_MACAddress, m, 6); } }
    else { unsigned char m[6] = { 0x0a, (unsigned char)client, 0x22, 0x33, 0x44, 0x66 }; memcpy(d->cli_MACAddress, m, 6); }
    d->cli_BytesSent = bytes; d->cli_Active = 1; d->cli_SNR = 40;
    sm_client_conn_t *c = (sm_client_conn_t *)mca_conn_buf; c->connect_ts = 100; c->disconnect_ts = 200; c->duration_ms = 300;
}

static void make_id(const unsigned char *mac, unsigned vap, char *out) { snprintf(out, 22, "%02x%02x%02x%02x%02x%02x_%08x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], vap); }

extern "C" void run_all_tests_client_sample_add(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mca_suite[i].test_name != NULL; i++) {
        mca_case_t *tc = &mca_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_client_sample_add_input(tc);
        sm_client_cache_t *cache = (sm_client_cache_t *)mca_cache_buf;
        /* pre-fill (unpoisoned, no failures): other clients and prior samples of the target client */
        if (tc->nul != 6) {
            for (int k = 0; k < tc->others; k++) { set_dev(tc, k + 1, 10 + k); mca_set_fail(0, 0); mca_call(cache, 0, 1, mca_ssid_buf, mca_if_buf, (wifi_associated_dev3_t *)mca_dev_buf, (sm_client_conn_t *)mca_conn_buf); }
            for (int k = 0; k < tc->prior; k++) { set_dev(tc, -1, 1000 + k); mca_set_fail(0, 0); mca_call(cache, tc->radio, tc->vap, mca_ssid_buf, mca_if_buf, (wifi_associated_dev3_t *)mca_dev_buf, (sm_client_conn_t *)mca_conn_buf); }
        }
        set_dev(tc, -1, 5000);
        unsigned char mac[6]; memcpy(mac, ((wifi_associated_dev3_t *)mca_dev_buf)->cli_MACAddress, 6);
        mca_set_fail(tc->fail_at, tc->fail_sample);
        poison(1);
        int ret = mca_call(tc->nul == 1 ? NULL : cache, tc->radio, tc->vap, tc->nul == 4 ? NULL : mca_ssid_buf, tc->nul == 5 ? NULL : mca_if_buf,
                           tc->nul == 2 ? NULL : (wifi_associated_dev3_t *)mca_dev_buf, tc->nul == 3 ? NULL : (sm_client_conn_t *)mca_conn_buf);
        poison(0);
        mca_set_fail(0, 0);
        /* model */
        int ok = 1;
        int exist = tc->prior > 0;
        int fail = (tc->nul != 0) || tc->fail_sample || (!exist && tc->fail_at >= 1 && tc->fail_at <= 4);
        int eret = fail ? -1 : 0;
        if (ret != eret) { printf("    status %d, expected %d\n", ret, eret); ok = 0; }
        if (tc->nul != 6) {
            unsigned ecl = tc->others + ((exist || !fail) ? 1 : 0);
            if (mca_map_count(cache->clients) != ecl) { printf("    %u clients in the cache, expected %u\n", mca_map_count(cache->clients), ecl); ok = 0; }
            char id[22]; make_id(mac, tc->vap, id);
            sm_client_t *cl = (sm_client_t *)mca_map_get(cache->clients, id);
            int en = tc->prior + (fail ? 0 : 1);
            if (en > 0 && !cl) { printf("    client %s missing\n", id); ok = 0; }
            else if (cl) {
                int cnt; dpp_client_record_t *tail; mca_samples_count(cl, &cnt, &tail);
                if (cnt != en) { printf("    %d samples, expected %d\n", cnt, en); ok = 0; }
                else if (!fail && (!tail || tail->stats.bytes_tx != 5000 || memcmp(tail->info.mac, mac, 6) || !cl->is_updated)) { printf("    tail sample / is_updated wrong\n"); ok = 0; }
            }
        }
        int lb, ls; mca_cleanup(cache, &lb, &ls);
        if (lb || ls) { printf("    leaked: %d blocks (client / key / hash entry), %d samples\n", lb, ls); ok = 0; }
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\nclient_sample_add: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
