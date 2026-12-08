/*
 * TEST CASES / CONSTRUCTOR: construct_client_sample_add
 *
 * Stand-ins: wifi manager with a 12-entry interface map (radio r owns entries r*4 .. r*4+3, vap names "vap<N>_2g/_5g/_6g"), caller-owned ssid_t (char[32]), if_name_t (char[16]), wifi_associated_dev3_t,
 * sm_client_conn_t and sm_client_cache_t buffers (poisoned past their sizes by the runner), the REAL hash map / queue code of collection.c, and an allocation recorder (the n-th allocation of the call
 * - client, key copy, hash element, queue element - can be made to fail, dpp_client_record_alloc can be made to fail).  The cache is pre-filled through the function itself with "others" clients and
 * "prior" samples of the target client (same MAC and vap).
 * Inputs crossed: NULL cache / dev3 / conn_info / ssid / ifname / cache->clients, radio_index 0 / 1 / 3, vap_index 0 / 5 / 0xFFFFFFFF, MAC zero / 0xff / normal, SSID 32 characters, ifname 16 characters,
 * 0 / 1 / 3 / 10 other clients, 0 / 1 / 3 prior samples, allocation failures 1..4 for a new client and for an existing one, sample allocation failure.
 * Expected (CORRECT behaviour, independent model in the runner): the sample is appended to the client "<mac>_<vap_index as %08x>" (client created on the first sample), is_updated set, other clients
 * untouched; every failure (NULL pointer, failed allocation of the sample, the client, its key or its hash entry) -> RETURN_ERR with the cache unchanged, nothing leaked (no orphan client, key or
 * sample) and no use of a freed client.  Rows with last = 1 break the original: they run LAST.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mca.h"

alignas(16) char mca_ssid_buf[sizeof(ssid_t) + MCA_PAD];
alignas(16) char mca_if_buf[sizeof(if_name_t) + MCA_PAD];
alignas(16) char mca_dev_buf[sizeof(wifi_associated_dev3_t) + MCA_PAD];
alignas(16) char mca_conn_buf[sizeof(sm_client_conn_t) + MCA_PAD];
alignas(16) char mca_mgr_buf[sizeof(wifi_mgr_t) + MCA_PAD];
alignas(16) char mca_cache_buf[sizeof(sm_client_cache_t) + MCA_PAD];

/* name, nul, radio, vap, mac, others, prior, fail_at, fail_sample, ssidlen, iflen, last */
mca_case_t mca_suite[] = {
    { "ok_new_client_radio0",              0, 0, 0, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "ok_new_client_radio1_vap5",         0, 1, 5, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "ok_second_sample_same_client",      0, 0, 1, 0, 0, 1, 0, 0, 8, 5, 0 },
    { "ok_fourth_sample_same_client",      0, 1, 2, 0, 0, 3, 0, 0, 8, 5, 0 },
    { "ok_new_client_with_3_others",       0, 0, 3, 0, 3, 0, 0, 0, 8, 5, 0 },
    { "ok_new_client_with_10_others",      0, 2, 4, 0, 10, 0, 0, 0, 8, 5, 0 },
    { "ok_existing_client_among_others",   0, 1, 1, 0, 3, 2, 0, 0, 8, 5, 0 },
    { "ok_vap_index_max",                  0, 0, 0xFFFFFFFFu, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "ok_mac_zero",                       0, 0, 2, 1, 0, 0, 0, 0, 8, 5, 0 },
    { "ok_mac_ff",                         0, 1, 2, 2, 1, 0, 0, 0, 8, 5, 0 },
    { "ok_radio_index_3_type_none",        0, 3, 2, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "ok_ssid_32_ifname_16",              0, 0, 2, 0, 0, 0, 0, 0, 32, 16, 0 },
    { "ok_ssid_empty_ifname_empty",        0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0 },
    { "ok_alloc_fail_1_existing_client",   0, 0, 2, 0, 0, 1, 1, 0, 8, 5, 0 },
    { "ok_alloc_fail_4_existing_client",   0, 0, 2, 0, 2, 2, 4, 0, 8, 5, 0 },
    { "cache_null",                        1, 0, 2, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "dev3_null",                         2, 0, 2, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "conn_info_null",                    3, 0, 2, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "ssid_null",                         4, 0, 2, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "ifname_null",                       5, 0, 2, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "cache_clients_null",                6, 0, 2, 0, 0, 0, 0, 0, 8, 5, 0 },
    { "sample_alloc_fails",                0, 0, 2, 0, 0, 0, 0, 1, 8, 5, 0 },
    { "sample_alloc_fails_existing",       0, 0, 2, 0, 1, 2, 0, 1, 8, 5, 0 },
    { "client_calloc_fails",               0, 0, 2, 0, 1, 0, 1, 0, 8, 5, 0 },
    /* wrong behaviour / leak (no abort) */
    { "key_strdup_fails",                  0, 0, 2, 0, 1, 0, 2, 0, 8, 5, 0 },
    { "hash_element_malloc_fails",         0, 0, 2, 0, 1, 0, 3, 0, 8, 5, 0 },
    { "key_strdup_fails_empty_cache",      0, 0, 2, 0, 0, 0, 2, 0, 8, 5, 0 },
    /* inputs that crash the original: run LAST */
    { "rej_queue_push_fails",                  0, 0, 2, 0, 1, 0, 4, 0, 8, 5, 1 },
    { "rej_queue_push_fails_empty_cache",      0, 1, 5, 0, 0, 0, 4, 0, 8, 5, 1 },
    { "rej_queue_push_fails_10_others",        0, 2, 7, 1, 10, 0, 4, 0, 8, 5, 1 },
    { NULL, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }
};

void construct_client_sample_add_input(const mca_case_t *tc)
{
    memset(mca_mgr_buf, 0, sizeof(mca_mgr_buf)); memset(mca_ssid_buf, 0, sizeof(mca_ssid_buf)); memset(mca_if_buf, 0, sizeof(mca_if_buf));
    memset(mca_dev_buf, 0, sizeof(mca_dev_buf)); memset(mca_conn_buf, 0, sizeof(mca_conn_buf)); memset(mca_cache_buf, 0, sizeof(mca_cache_buf));
    wifi_mgr_t *m = (wifi_mgr_t *)mca_mgr_buf; wifi_platform_property_t *p = &m->hal_cap.wifi_prop;
    p->numRadios = MAX_NUM_RADIOS;
    static const char *tag[3] = { "2g", "5g", "6g" };
    for (int i = 0; i < MAX_NUM_RADIOS * MAX_NUM_VAP_PER_RADIO; i++) {
        p->interface_map[i].rdk_radio_index = i / MAX_NUM_VAP_PER_RADIO; p->interface_map[i].index = i;
        snprintf(p->interface_map[i].interface_name, 64, "wlan%d", i);
        snprintf(p->interface_map[i].vap_name, 64, "vap%d_%s", i, tag[i / MAX_NUM_VAP_PER_RADIO]);
    }
    mca_mgr_null = 0;
    memset(mca_ssid_buf, 'Z', sizeof(ssid_t)); for (int i = 0; i < tc->ssidlen; i++) mca_ssid_buf[i] = 'a' + (i % 26); if (tc->ssidlen < (int)sizeof(ssid_t)) mca_ssid_buf[tc->ssidlen] = 0;
    memset(mca_if_buf, 'Z', sizeof(if_name_t));   for (int i = 0; i < tc->iflen; i++)   mca_if_buf[i] = 'A' + (i % 26);   if (tc->iflen < (int)sizeof(if_name_t)) mca_if_buf[tc->iflen] = 0;
    sm_client_cache_t *cache = (sm_client_cache_t *)mca_cache_buf;
    cache->clients = (tc->nul == 6) ? NULL : mca_map_create();
}
