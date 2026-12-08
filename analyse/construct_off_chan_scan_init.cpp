/*
 * TEST CASES / CONSTRUCTOR: construct_off_chan_scan_init
 *
 * Stand-ins: the wifi manager (rfc flags, band of every radio, ccsp trace pointers), the controller (apps manager, scheduler), the ocs app (one off_channel_param_t per radio) and the radio
 * operation (channel, countryCode) are caller-owned structs, each followed by 2048 poisoned bytes (runner); the country table is a global array of 8 entries (0 US, 1 CA, 2 GB, 3 DE, 4 JP, 5 FR,
 * 6 AU, 7 CN); the scheduler and monitor push are recorders.
 * Inputs crossed: radio_index 0 / 1 / 2 / 3 / 4 (3 radios), non-5G bands (2.4G, 6G) and 5G / 5L / 5H, RFC off / on, Tscan / Nscan / Tidle zero, current scan period equal / different / Nscan zero,
 * scheduler id 0 / set, DFS rfc / DFS at bootup, countries US / CA / GB / DE / JP / FR, radio operation missing, monitor push failing, manager / controller missing and (last) country codes
 * 8 / 9 / 1000 / -1 outside the table.
 * Expected (CORRECT behaviour, independent model in the runner): invalid radio index, missing manager or controller -> RETURN_ERR without touching anything; the RFC flag is stored for a valid radio;
 * a non-5G radio -> RETURN_OK; scan disabled (RFC off or a zero parameter) or DFS enabled with a country other than US / CA / GB (the comment says the scan must not run) -> the scan period is
 * updated (Nscan if it changed and is non-zero, else 10800), a scheduler task is added once (period * 1000 ms) and a "stop" request is pushed, RETURN_OK; otherwise a "start" request is pushed
 * (failure -> RETURN_ERR) and an existing scheduler task is cancelled and cleared; a missing radio operation or a country code outside the table -> RETURN_ERR.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "moc.h"

alignas(16) char moc_mgr_buf[sizeof(wifi_mgr_t) + MOC_PAD];
alignas(16) char moc_ctrl_buf[sizeof(wifi_ctrl_t) + MOC_PAD];
alignas(16) char moc_app_buf[sizeof(wifi_app_t) + MOC_PAD];
alignas(16) char moc_oper_buf[sizeof(wifi_radio_operationParam_t) + MOC_PAD];
int  moc_mgr_null, moc_ctrl_null, moc_oper_null, moc_push_ret, moc_ncalls; char moc_calls[16][96];
struct wifiCountryEnumStrMapMember wifiCountryMapMembers[MOC_NCC] = {
    {0, "US", "840"}, {1, "CA", "124"}, {2, "GB", "826"}, {3, "DE", "276"}, {4, "JP", "392"}, {5, "FR", "250"}, {6, "AU", "036"}, {7, "CN", "156"} };

/* name, idx, band, rfc, dfs, dfsboot, tscan, nscan, tidle, curr, sched, mgr_null, ctrl_null, oper_null, cc, push_ret */
moc_case_t moc_suite[] = {
    { "run_scan_us",                 0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "run_scan_radio_1",            1, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "run_scan_radio_2",            2, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "run_scan_band_5L",            0, 4, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "run_scan_band_5H",            0, 8, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "run_scan_cancels_scheduler",  0, 2, 1, 0, 0, 100, 3600, 10, 0, 55, 0,0,0, 0, 0 },
    { "push_start_fails",            0, 2, 1, 0, 0, 100, 3600, 10, 0, 55, 0,0,0, 0, -1 },
    { "push_start_fails_no_sched",   0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, -1 },
    { "band_2g_returns_ok",          0, 1, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "band_6g_returns_ok",          0, 16, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "band_2g_rfc_stored",          1, 1, 0, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "rfc_off",                     0, 2, 0, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "rfc_off_sched_set",           0, 2, 0, 0, 0, 100, 3600, 10, 0, 55, 0,0,0, 0, 0 },
    { "tscan_zero",                  0, 2, 1, 0, 0, 0, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "nscan_zero",                  0, 2, 1, 0, 0, 100, 0, 10, 0, 0, 0,0,0, 0, 0 },
    { "tidle_zero",                  0, 2, 1, 0, 0, 100, 3600, 0, 0, 0, 0,0,0, 0, 0 },
    { "disabled_curr_equals_nscan",  0, 2, 0, 0, 0, 100, 3600, 10, 3600, 0, 0,0,0, 0, 0 },
    { "disabled_curr_differs",       0, 2, 0, 0, 0, 100, 3600, 10, 99, 0, 0,0,0, 0, 0 },
    { "disabled_nscan_zero_curr_5",  0, 2, 1, 0, 0, 100, 0, 10, 5, 0, 0,0,0, 0, 0 },
    { "oper_null_enabled",           0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,1, 0, 0 },
    { "oper_null_disabled_ok",       0, 2, 0, 0, 0, 100, 3600, 10, 0, 0, 0,0,1, 0, 0 },
    { "dfs_us_runs",                 0, 2, 1, 1, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "dfs_ca_runs",                 0, 2, 1, 1, 0, 100, 3600, 10, 0, 0, 0,0,0, 1, 0 },
    { "dfs_gb_runs",                 0, 2, 1, 0, 1, 100, 3600, 10, 0, 0, 0,0,0, 2, 0 },
    { "dfs_de_must_skip",            0, 2, 1, 1, 0, 100, 3600, 10, 0, 0, 0,0,0, 3, 0 },
    { "dfs_jp_must_skip",            0, 2, 1, 1, 0, 100, 3600, 10, 0, 0, 0,0,0, 4, 0 },
    { "dfsboot_fr_must_skip",        0, 2, 1, 0, 1, 100, 3600, 10, 0, 0, 0,0,0, 5, 0 },
    { "dfs_de_skip_sched_set",       0, 2, 1, 1, 0, 100, 3600, 10, 0, 55, 0,0,0, 3, 0 },
    { "dfs_de_skip_curr_differs",    0, 2, 1, 1, 0, 100, 3600, 10, 77, 0, 0,0,0, 3, 0 },
    { "no_dfs_de_runs",              0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 3, 0 },
    { "no_dfs_jp_runs",              0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 4, 0 },
    { "country_last_entry_cn",       0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 7, 0 },
    { "country_au_dfs_must_skip",    0, 2, 1, 1, 1, 100, 3600, 10, 0, 0, 0,0,0, 6, 0 },
    /* inputs that crashed the original */
    { "rej_ctrl_null",                   0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,1,0, 0, 0 },
    { "rej_mgr_null",                    0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 1,0,0, 0, 0 },
    { "rej_radio_index_3",               3, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "rej_radio_index_4",               4, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 0, 0 },
    { "rej_country_code_8",              0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 8, 0 },
    { "rej_country_code_9",              0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 9, 0 },
    { "rej_country_code_1000",           0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, 1000, 0 },
    { "rej_country_code_negative",       0, 2, 1, 0, 0, 100, 3600, 10, 0, 0, 0,0,0, -1, 0 },
    { NULL, 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0 }
};

void construct_off_chan_scan_init_input(const moc_case_t *tc)
{
    memset(moc_mgr_buf, 0, sizeof(moc_mgr_buf)); memset(moc_ctrl_buf, 0, sizeof(moc_ctrl_buf)); memset(moc_app_buf, 0, sizeof(moc_app_buf)); memset(moc_oper_buf, 0, sizeof(moc_oper_buf));
    wifi_mgr_t *m = (wifi_mgr_t *)moc_mgr_buf; wifi_app_t *a = (wifi_app_t *)moc_app_buf; wifi_radio_operationParam_t *o = (wifi_radio_operationParam_t *)moc_oper_buf;
    m->rfc_dml_parameters.dfs_rfc = tc->dfs; m->rfc_dml_parameters.dfsatbootup_rfc = tc->dfsboot; m->rfc_dml_parameters.wifi_offchannelscan_app_rfc = tc->rfc;
    for (int i = 0; i < MAX_NUM_RADIOS; i++) {
        m->radio_config[i].oper.band = tc->band;
        a->data.u.ocs[i].TscanMsec = tc->tscan; a->data.u.ocs[i].NscanSec = tc->nscan; a->data.u.ocs[i].TidleSec = tc->tidle;
        a->data.u.ocs[i].curr_off_channel_scan_period = tc->curr; a->data.u.ocs[i].ocs_scheduler_id = tc->sched;
    }
    o->channel = 36; o->countryCode = tc->cc;
    moc_mgr_null = tc->mgr_null; moc_ctrl_null = tc->ctrl_null; moc_oper_null = tc->oper_null; moc_push_ret = tc->push_ret; moc_ncalls = 0; memset(moc_calls, 0, sizeof(moc_calls));
}
