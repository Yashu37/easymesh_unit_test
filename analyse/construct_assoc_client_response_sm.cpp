/*
 * TEST CASES / CONSTRUCTOR: construct_assoc_client_response_sm
 *
 * Stand-ins: the wifi manager with an interface map (12 entries: radio r owns vap indexes r*4 .. r*4+3, vap names "vap<N>", interface names "wlan<N>"), the provider response (radio_index, vap_index,
 * stat_pointer, stat_array_size) in a caller-owned buffer (poisoned past its size by the runner), the stat buffer (a heap block of exactly stat_array_size * sizeof(sta_data_t)) and the destination
 * client_assoc_stats (a heap block of exactly MAX_NUM_RADIOS * sizeof(client_assoc_stats_t), pre-filled with 0xDD; the target vap's stats with 0xEE when "prefill"); handle_ready_client_stats is a recorder.
 * Inputs crossed: NULL response / manager / client_assoc_stats, radio_index 0 / 1 / 2 / 3 / 5, vap indexes of every radio and unknown ones, vap_index 31 / 32 / 40 (bit position of the presence mask),
 * stat_array_size 0 / 1 / 50 / 100 / 101 / 400, a NULL stat_pointer, presence / required masks (single vap, all vaps, already present, not yet complete), a vap name of 31 / 32 / 40 / 63 characters,
 * and a map in which every entry belongs to one radio (vap array index beyond MAX_NUM_VAP_PER_RADIO).
 * Expected (CORRECT behaviour, independent model in the runner): a valid response stores the stats of that vap (older data cleared, count kept, presence bit set), pushes the radio's stats when the
 * presence mask equals the required mask and then clears the mask; anything invalid (NULL pointers, radio index >= MAX_NUM_RADIOS, unknown vap, vap_index >= 32, more than BSS_MAX_NUM_STATIONS
 * stations, NULL stat pointer, vap array index >= MAX_NUM_VAP_PER_RADIO) -> RETURN_ERR with the stats untouched; long VAP names (up to 63 characters = wifi_vap_name_t) are handled.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mas.h"

alignas(16) char mas_resp_buf[sizeof(wifi_provider_response_t) + MAS_PAD];
alignas(16) char mas_mgr_buf[sizeof(wifi_mgr_t) + MAS_PAD];
int  mas_mgr_null, mas_nready; void *mas_ready_stats[4]; size_t mas_ready_num[4]; unsigned mas_ready_mask[4], mas_ready_radio[4];
void *mas_stat_buf;

/* name, resp_null, mgr_null, stats_null, radio, vap, stat_n, ptr_null, layout, namelen, req, pre, prefill */
mas_case_t mas_suite[] = {
    { "ok_radio0_vap0_one_sta",        0,0,0, 0,0, 1,0, 0,0, 0x1,0, 1 },
    { "ok_radio0_vap1",                0,0,0, 0,1, 5,0, 0,0, 0x2,0, 1 },
    { "ok_radio1_vap5",                0,0,0, 1,5, 3,0, 0,0, 0x20,0, 1 },
    { "ok_radio2_vap11_last",          0,0,0, 2,11, 2,0, 0,0, 0x800,0, 1 },
    { "ok_zero_stations",              0,0,0, 0,2, 0,0, 0,0, 0x4,0, 1 },
    { "ok_zero_stations_null_ptr",     0,0,0, 0,2, 0,1, 0,0, 0x4,0, 1 },
    { "ok_50_stations",                0,0,0, 1,6, 50,0, 0,0, 0x40,0, 1 },
    { "ok_100_stations_max",           0,0,0, 2,10, 100,0, 0,0, 0x400,0, 1 },
    { "ok_mask_not_complete",          0,0,0, 0,1, 2,0, 0,0, 0x3,0, 1 },
    { "ok_mask_complete_two_vaps",     0,0,0, 0,1, 2,0, 0,0, 0x3,0x1, 1 },
    { "ok_mask_complete_resets",       0,0,0, 1,4, 1,0, 0,0, 0x30,0x20, 1 },
    { "ok_bit_already_present",        0,0,0, 0,0, 1,0, 0,0, 0x1,0x1, 1 },
    { "ok_req_zero_never_equal",       0,0,0, 0,3, 1,0, 0,0, 0x0,0x0, 1 },
    { "ok_vap_index_31_bit",           0,0,0, 0,3, 1,0, 4,0, 0x8,0, 1 },
    { "ok_name_len_31",                0,0,0, 0,1, 2,0, 2,31, 0x2,0, 1 },
    { "ok_name_len_1",                 0,0,0, 0,1, 2,0, 2,1, 0x2,0, 1 },
    { "ok_prefill_cleared_tail",       0,0,0, 2,9, 3,0, 0,0, 0x200,0x0, 1 },
    { "ok_radio1_vap7",                0,0,0, 1,7, 4,0, 0,0, 0x80,0, 0 },
    { "unknown_vap_index",             0,0,0, 0,99, 1,0, 0,0, 0x1,0, 1 },
    { "unknown_vap_index_12",          0,0,0, 0,12, 1,0, 0,0, 0x1,0, 1 },
    { "stats_pointer_null_n_zero",     0,0,0, 1,5, 0,1, 0,0, 0x20,0, 1 },
    { "vap_index_32_shift_alias",      0,0,0, 0,32, 1,0, 5,0, 0x1,0, 1 },
    { "vap_index_40_shift_alias",      0,0,0, 0,40, 1,0, 6,0, 0x100,0, 1 },
    { "stat_n_101_into_next_vap",      0,0,0, 0,0, 101,0, 0,0, 0x1,0, 1 },
    /* inputs that crash the original: run LAST */
    { "rej_resp_null",                     1,0,0, 0,0, 1,0, 0,0, 0x1,0, 0 },
    { "rej_mgr_null",                      0,1,0, 0,0, 1,0, 0,0, 0x1,0, 0 },
    { "rej_client_assoc_stats_null",       0,0,1, 0,0, 1,0, 0,0, 0x1,0, 0 },
    { "rej_stat_pointer_null_n_5",         0,0,0, 0,0, 5,1, 0,0, 0x1,0, 1 },
    { "rej_radio_index_3",                 0,0,0, 3,0, 1,0, 0,0, 0x1,0, 0 },
    { "rej_name_len_32",                   0,0,0, 0,1, 2,0, 2,32, 0x2,0, 1 },
    { "rej_name_len_40",                   0,0,0, 0,1, 2,0, 2,40, 0x2,0, 1 },
    { "rej_name_len_63",                   0,0,0, 0,1, 2,0, 2,63, 0x2,0, 1 },
    { "rej_stat_n_400_last_vap",           0,0,0, 2,11, 400,0, 0,0, 0x800,0, 1 },
    { "rej_stat_n_101_last_vap",           0,0,0, 2,11, 101,0, 0,0, 0x800,0, 1 },
    { "rej_vap_array_index_beyond_max",    0,0,0, 2,4, 1,0, 1,0, 0x10,0, 1 },
    { NULL, 0,0,0, 0,0, 0,0, 0,0, 0,0, 0 }
};

void mas_free_inputs(void)
{
    client_assoc_stats_t **slot = mas_stats_slot();
    free(*slot); *slot = NULL; free(mas_stat_buf); mas_stat_buf = NULL;
}

void construct_assoc_client_response_sm_input(const mas_case_t *tc)
{
    mas_free_inputs();
    memset(mas_mgr_buf, 0, sizeof(mas_mgr_buf)); memset(mas_resp_buf, 0, sizeof(mas_resp_buf));
    wifi_mgr_t *m = (wifi_mgr_t *)mas_mgr_buf; wifi_platform_property_t *p = &m->hal_cap.wifi_prop;
    p->numRadios = MAX_NUM_RADIOS;
    for (int i = 0; i < MAX_NUM_RADIOS * MAX_NUM_VAP_PER_RADIO; i++) {
        p->interface_map[i].rdk_radio_index = (tc->layout == 1) ? 2 : i / MAX_NUM_VAP_PER_RADIO;
        p->interface_map[i].index = i;
        snprintf(p->interface_map[i].interface_name, 64, "wlan%d", i);
        snprintf(p->interface_map[i].vap_name, 64, "vap%d", i);
    }
    if (tc->layout == 2) { int t = tc->vap_index; memset(p->interface_map[t].vap_name, 'n', tc->namelen); p->interface_map[t].vap_name[tc->namelen] = 0; }
    if (tc->layout == 4) p->interface_map[3].index = 31;          /* index 31 for the 4th entry */
    if (tc->layout == 5) p->interface_map[0].index = 32;          /* vap_index 32 exists in the map */
    if (tc->layout == 6) p->interface_map[3].index = 40;
    if (!tc->stats_null) {
        client_assoc_stats_t *s = (client_assoc_stats_t *)malloc(MAX_NUM_RADIOS * sizeof(client_assoc_stats_t));     /* exact size: redzone right behind radio 2 */
        memset(s, 0xDD, MAX_NUM_RADIOS * sizeof(client_assoc_stats_t));
        for (int r = 0; r < MAX_NUM_RADIOS; r++) { s[r].assoc_stats_vap_presence_mask = 0; s[r].req_stats_vap_mask = 0; }
        if (tc->radio < MAX_NUM_RADIOS) { s[tc->radio].assoc_stats_vap_presence_mask = tc->pre_mask; s[tc->radio].req_stats_vap_mask = tc->req_mask; }
        if (tc->prefill && tc->radio < MAX_NUM_RADIOS) {
            int a = tc->vap_index % MAX_NUM_VAP_PER_RADIO;
            memset(s[tc->radio].client_assoc_data[a].assoc_stats, 0xEE, sizeof(s[tc->radio].client_assoc_data[a].assoc_stats));
        }
        *mas_stats_slot() = s;
    }
    int n = tc->stat_n > 0 ? tc->stat_n : 1;
    mas_stat_buf = malloc((size_t)n * sizeof(sta_data_t));
    for (int i = 0; i < n; i++) memset((char *)mas_stat_buf + (size_t)i * sizeof(sta_data_t), (i % 250) + 1, sizeof(sta_data_t));
    wifi_provider_response_t *r = (wifi_provider_response_t *)mas_resp_buf;
    r->args.radio_index = tc->radio; r->args.vap_index = tc->vap_index; r->stat_pointer = tc->stat_ptr_null ? NULL : mas_stat_buf; r->stat_array_size = tc->stat_n;
    mas_mgr_null = tc->mgr_null; mas_nready = 0;
}
