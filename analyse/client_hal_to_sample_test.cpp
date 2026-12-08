/*
 * TEST RUNNER: client_hal_to_sample_test
 *
 * Poisoned around the call: the ssid_t array past 32 bytes, the if_name_t array past 16 bytes, the wifi_associated_dev3_t, sm_client_conn_t and wifi manager stand-ins past their sizes.  The result
 * is an exact-size heap block (redzone), pre-filled with 0xCC.  check() replays the intended behaviour in an independent model on a snapshot of the record and compares the whole record
 * (the essid / ifname strings are compared as strings, the rest byte for byte) plus the status.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mch.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mch_ssid_buf[sizeof(ssid_t)], MCH_PAD);
    op(&mch_if_buf[sizeof(if_name_t)], MCH_PAD);
    op(&mch_dev_buf[sizeof(wifi_associated_dev3_t)], MCH_PAD);
    op(&mch_conn_buf[sizeof(sm_client_conn_t)], MCH_PAD);
    op(&mch_mgr_buf[sizeof(wifi_mgr_t)], MCH_PAD);
}

static int check(const mch_case_t *tc, int ret, dpp_client_record_t *res, const dpp_client_record_t *snap)
{
    int ok = 1; int eret = (tc->nul >= 1 && tc->nul <= 5) ? -1 : 0;
    if (ret != eret) { printf("    status %d, expected %d\n", ret, eret); ok = 0; }
    if (!res) return ok;
    dpp_client_record_t E = *snap;
    char essid[RADIO_ESSID_LEN + 1] = {0}, ifn[RADIO_IFNAME_LEN] = {0};
    if (eret == 0) {
        static const radio_type_t t0[3] = { RADIO_TYPE_2G, RADIO_TYPE_5G, RADIO_TYPE_6G }, t1[3] = { RADIO_TYPE_2G, RADIO_TYPE_5GL, RADIO_TYPE_5GU };
        E.info.type = (tc->radio >= MAX_NUM_RADIOS || tc->map == 2 || tc->nul == 6) ? RADIO_TYPE_NONE : (tc->map == 1 ? t1 : t0)[tc->radio];
        wifi_associated_dev3_t *d = (wifi_associated_dev3_t *)mch_dev_buf; sm_client_conn_t *c = (sm_client_conn_t *)mch_conn_buf;
        memcpy(E.info.mac, d->cli_MACAddress, 6);
        for (int i = 0; i < tc->ssidlen && i < 32; i++) essid[i] = mch_ssid_buf[i];
        for (int i = 0; i < tc->iflen && i < 15; i++) ifn[i] = mch_if_buf[i];
        E.stats.bytes_tx = d->cli_BytesSent; E.stats.frames_tx = d->cli_TxFrames; E.stats.retries_tx = d->cli_RetransCount; E.stats.errors_tx = d->cli_ErrorsSent;
        E.stats.bytes_rx = d->cli_BytesReceived; E.stats.frames_rx = d->cli_PacketsReceived; E.stats.retries_rx = d->cli_RxRetries; E.stats.errors_rx = d->cli_RxErrors;
        E.stats.rate_tx = (double)d->cli_LastDataDownlinkRate; E.stats.rate_rx = (double)d->cli_LastDataUplinkRate; E.stats.rssi = d->cli_SNR;
        E.is_connected = d->cli_Active; E.connected = (uint32_t)d->cli_Associations; E.disconnected = d->cli_Disassociations;
        E.connect_ts = c->connect_ts; E.disconnect_ts = c->disconnect_ts; E.duration_ms = c->duration_ms;
        if (strcmp(res->info.essid, essid)) { printf("    essid \"%s\", expected \"%s\"\n", res->info.essid, essid); ok = 0; }
        if (strcmp(res->info.ifname, ifn)) { printf("    ifname \"%s\", expected \"%s\"\n", res->info.ifname, ifn); ok = 0; }
    }
    /* strings compared above: take the result's bytes for those two regions, then compare the whole record */
    dpp_client_record_t R = *res; memset(R.info.essid, 0, sizeof(R.info.essid)); memset(R.info.ifname, 0, sizeof(R.info.ifname)); memset(E.info.essid, 0, sizeof(E.info.essid)); memset(E.info.ifname, 0, sizeof(E.info.ifname));
    if (memcmp(&R, &E, sizeof(R)) != 0) {
        size_t off = 0; while (off < sizeof(R) && ((unsigned char *)&R)[off] == ((unsigned char *)&E)[off]) off++;
        printf("    record differs from the expected one (first difference at byte %zu)\n", off); ok = 0;
    }
    return ok;
}

extern "C" void run_all_tests_client_hal_to_sample(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mch_suite[i].test_name != NULL; i++) {
        mch_case_t *tc = &mch_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_client_hal_to_sample_input(tc);
        dpp_client_record_t *res = (dpp_client_record_t *)malloc(sizeof(dpp_client_record_t));      /* exact size: redzone right behind it */
        memset(res, 0xCC, sizeof(*res));
        res->info.ifname[RADIO_IFNAME_LEN - 1] = 0; res->info.essid[RADIO_ESSID_LEN] = 0;      /* the bytes the function never writes are 0 in a calloc'd record */
        dpp_client_record_t snap = *res;
        poison(1);
        int ret = mch_call(tc->radio, tc->nul == 4 ? NULL : mch_ssid_buf, tc->nul == 5 ? NULL : mch_if_buf, tc->nul == 2 ? NULL : (wifi_associated_dev3_t *)mch_dev_buf,
                           tc->nul == 3 ? NULL : (sm_client_conn_t *)mch_conn_buf, tc->nul == 1 ? NULL : res);
        poison(0);
        int ok = check(tc, ret, tc->nul == 1 ? NULL : res, &snap);
        free(res);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\nclient_hal_to_sample: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
