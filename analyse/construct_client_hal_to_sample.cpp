/*
 * TEST CASES / CONSTRUCTOR: construct_client_hal_to_sample
 *
 * Stand-ins: wifi manager with a 12-entry interface map (radio r owns entries r*4 .. r*4+3; vap names "vap<N>_2g/_5g/_6g" (map 0), "_2g/_5gl/_5gh" (map 1) or no band tag (map 2); interface names
 * "wlan<N>"), caller-owned ssid_t (char[32]) and if_name_t (char[16]) buffers poisoned past their size by the runner, a wifi_associated_dev3_t and an sm_client_conn_t in poisoned-tail buffers, and a
 * result record (exact-size heap block, pre-filled with 0xCC).
 * Inputs crossed: NULL result / dev3 / conn_info / ssid / ifname / wifi manager, radio_index 0 / 1 / 2 / 3 / 100 with three band maps, ssid lengths 0 / 1 / 31 / 32 (full array, no terminator), ifname
 * lengths 0 / 1 / 14 / 15 / 16 (full array), counters zero / typical / maximum, negative SNR, connected flags.
 * Expected (CORRECT behaviour, independent model in the runner): the record gets the radio type of the band (NONE for an unknown band / radio_index >= MAX_NUM_RADIOS), the MAC, the SSID (at most 32
 * characters, taken from the 32-byte array only), the interface name (at most 15 characters), the stats / connectivity fields converted from dev3 / conn_info and nothing else changes; NULL pointers
 * (result, dev3, conn_info, ssid, ifname) -> RETURN_ERR, a NULL wifi manager gives radio type NONE (like an invalid radio_index); no read past the 32-byte ssid_t or the 16-byte if_name_t, also not through the log print.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mch.h"

alignas(16) char mch_ssid_buf[sizeof(ssid_t) + MCH_PAD];
alignas(16) char mch_if_buf[sizeof(if_name_t) + MCH_PAD];
alignas(16) char mch_dev_buf[sizeof(wifi_associated_dev3_t) + MCH_PAD];
alignas(16) char mch_conn_buf[sizeof(sm_client_conn_t) + MCH_PAD];
alignas(16) char mch_mgr_buf[sizeof(wifi_mgr_t) + MCH_PAD];

/* name, nul, radio, map, ssidlen, iflen, dev, conn, last */
mch_case_t mch_suite[] = {
    { "ok_radio0_2g_typical",          0, 0, 0, 8, 5, 0, 0, 0 },
    { "ok_radio1_5g",                  0, 1, 0, 8, 5, 0, 0, 0 },
    { "ok_radio2_6g",                  0, 2, 0, 8, 5, 0, 0, 0 },
    { "ok_map1_radio0_2g",             0, 0, 1, 8, 5, 0, 0, 0 },
    { "ok_map1_radio1_5gl",            0, 1, 1, 8, 5, 0, 0, 0 },
    { "ok_map1_radio2_5gh",            0, 2, 1, 8, 5, 0, 0, 0 },
    { "ok_map2_no_band_tag_none",      0, 1, 2, 8, 5, 0, 0, 0 },
    { "ok_radio_index_3_none",         0, 3, 0, 8, 5, 0, 0, 0 },
    { "ok_radio_index_100_none",       0, 100, 0, 8, 5, 0, 0, 0 },
    { "ok_ssid_empty",                 0, 0, 0, 0, 5, 0, 0, 0 },
    { "ok_ssid_1",                     0, 0, 0, 1, 5, 0, 0, 0 },
    { "ok_ssid_31",                    0, 1, 0, 31, 5, 0, 0, 0 },
    { "ok_ifname_empty",               0, 0, 0, 8, 0, 0, 0, 0 },
    { "ok_ifname_1",                   0, 0, 0, 8, 1, 0, 0, 0 },
    { "ok_ifname_14",                  0, 2, 0, 8, 14, 0, 0, 0 },
    { "ok_ifname_15",                  0, 2, 0, 8, 15, 0, 0, 0 },
    { "ok_ssid_31_ifname_15",          0, 1, 0, 31, 15, 0, 0, 0 },
    { "ok_dev_zero",                   0, 0, 0, 8, 5, 1, 0, 0 },
    { "ok_dev_max",                    0, 1, 0, 8, 5, 2, 0, 0 },
    { "ok_dev_negative_snr",           0, 2, 0, 8, 5, 3, 0, 0 },
    { "ok_dev_active_2",               0, 0, 0, 8, 5, 4, 0, 0 },
    { "ok_conn_zero",                  0, 0, 0, 8, 5, 0, 1, 0 },
    { "ok_conn_max",                   0, 1, 0, 8, 5, 0, 2, 0 },
    { "ok_all_zero_inputs",            0, 0, 0, 0, 0, 1, 1, 0 },
    { "ok_all_max_inputs",             0, 2, 1, 31, 15, 2, 2, 0 },
    { "result_null",                   1, 0, 0, 8, 5, 0, 0, 0 },
    { "dev3_null",                     2, 0, 0, 8, 5, 0, 0, 0 },
    { "conn_info_null",                3, 0, 0, 8, 5, 0, 0, 0 },
    /* inputs that crash the original: run LAST */
    { "rej_ssid_null",                     4, 0, 0, 8, 5, 0, 0, 1 },
    { "rej_ifname_null",                   5, 0, 0, 8, 5, 0, 0, 1 },
    { "rej_wifi_mgr_null",                 6, 0, 0, 8, 5, 0, 0, 1 },
    { "rej_ssid_len_32_no_terminator",     0, 0, 0, 32, 5, 0, 0, 1 },
    { "rej_ssid_len_32_ifname_empty",      0, 1, 0, 32, 0, 0, 0, 1 },
    { "rej_ifname_len_16_no_terminator",   0, 0, 0, 8, 16, 0, 0, 1 },
    { "rej_ssid_32_and_ifname_16",         0, 2, 0, 32, 16, 0, 0, 1 },
    { NULL, 0, 0, 0, 0, 0, 0, 0, 0 }
};

void construct_client_hal_to_sample_input(const mch_case_t *tc)
{
    memset(mch_mgr_buf, 0, sizeof(mch_mgr_buf)); memset(mch_ssid_buf, 0, sizeof(mch_ssid_buf)); memset(mch_if_buf, 0, sizeof(mch_if_buf));
    memset(mch_dev_buf, 0, sizeof(mch_dev_buf)); memset(mch_conn_buf, 0, sizeof(mch_conn_buf));
    wifi_mgr_t *m = (wifi_mgr_t *)mch_mgr_buf; wifi_platform_property_t *p = &m->hal_cap.wifi_prop;
    p->numRadios = MAX_NUM_RADIOS;
    static const char *tag0[3] = { "2g", "5g", "6g" }, *tag1[3] = { "2g", "5gl", "5gh" };
    for (int i = 0; i < MAX_NUM_RADIOS * MAX_NUM_VAP_PER_RADIO; i++) {
        int r = i / MAX_NUM_VAP_PER_RADIO;
        p->interface_map[i].rdk_radio_index = r; p->interface_map[i].index = i;
        snprintf(p->interface_map[i].interface_name, 64, "wlan%d", i);
        if (tc->map == 2) snprintf(p->interface_map[i].vap_name, 64, "vap%d", i);
        else snprintf(p->interface_map[i].vap_name, 64, "vap%d_%s", i, (tc->map == 1 ? tag1 : tag0)[r]);
    }
    /* ssid / ifname: letters, terminated only when shorter than the array; the rest of the array is 'Z' */
    memset(mch_ssid_buf, 'Z', sizeof(ssid_t)); for (int i = 0; i < tc->ssidlen; i++) mch_ssid_buf[i] = 'a' + (i % 26); if (tc->ssidlen < (int)sizeof(ssid_t)) mch_ssid_buf[tc->ssidlen] = 0;
    memset(mch_if_buf, 'Z', sizeof(if_name_t));   for (int i = 0; i < tc->iflen; i++)   mch_if_buf[i] = 'A' + (i % 26);   if (tc->iflen < (int)sizeof(if_name_t)) mch_if_buf[tc->iflen] = 0;
    wifi_associated_dev3_t *d = (wifi_associated_dev3_t *)mch_dev_buf;
    static const unsigned char mac[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    if (tc->dev == 0 || tc->dev == 3 || tc->dev == 4) {
        memcpy(d->cli_MACAddress, mac, 6); d->cli_LastDataDownlinkRate = 866; d->cli_LastDataUplinkRate = 433; d->cli_Active = (tc->dev == 4) ? 2 : 1; d->cli_SNR = (tc->dev == 3) ? -70 : 45;
        d->cli_BytesSent = 123456; d->cli_BytesReceived = 654321; d->cli_Disassociations = 3; d->cli_Associations = 7; d->cli_PacketsReceived = 1000; d->cli_ErrorsSent = 2; d->cli_RetransCount = 9;
        d->cli_TxFrames = 5000; d->cli_RxRetries = 11; d->cli_RxErrors = 4;
    } else if (tc->dev == 2) {
        memset(d->cli_MACAddress, 0xff, 6); d->cli_LastDataDownlinkRate = 0xffffffffu; d->cli_LastDataUplinkRate = 0xffffffffu; d->cli_Active = 1; d->cli_SNR = 0x7fffffff;
        d->cli_BytesSent = ~0ul; d->cli_BytesReceived = ~0ul; d->cli_Disassociations = 0xffffffffu; d->cli_Associations = ~0ull; d->cli_PacketsReceived = ~0ul; d->cli_ErrorsSent = ~0ul; d->cli_RetransCount = ~0ul;
        d->cli_TxFrames = ~0ull; d->cli_RxRetries = ~0ull; d->cli_RxErrors = ~0ull;
    }
    sm_client_conn_t *c = (sm_client_conn_t *)mch_conn_buf;
    if (tc->conn == 0) { c->connect_ts = 1700000000ull; c->disconnect_ts = 1700000500ull; c->duration_ms = 500000; }
    else if (tc->conn == 2) { c->connect_ts = ~0ull; c->disconnect_ts = ~0ull; c->duration_ms = ~0ull; }
    mch_mgr_null = (tc->nul == 6);
}
