/*
 * TEST CASES / CONSTRUCTOR: construct_memwraptool_event_webconfig_set_data
 *
 * Inputs crossed: subdoc type (memwraptool / other), each of the five numeric settings changed or not, heapwalk_duration vs heapwalk_interval
 * (valid / equal / smaller, with the interval changed or unchanged), enable toggled on / off / unchanged, the memwraptool RFC on / off, the
 * script call succeeding / failing, the config malloc failing, extreme values (0x7FFFFFFF, 0xFFFFFFFF) in the Heapwalkcheckrss.sh command line.
 * Expected (CORRECT behaviour) is computed by an independent model in the runner: RETURN_OK for an accepted config, RETURN_ERR when the config
 * cannot be allocated, when a changed interval exceeds the duration, or when enabling with the RFC off; the command line carries the five settings as
 * decimal numbers (unsigned values printed as unsigned); no allocation is leaked.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mwt.h"

char   mwt_cmd_slot[MWT_CMD_SZ + MWT_PAD];
alignas(16) char mwt_apps_buf[sizeof(wifi_app_t) + MWT_PAD];
alignas(16) char mwt_doc_buf[sizeof(webconfig_subdoc_data_t) + MWT_PAD];
wifi_rfc_dml_parameters_t mwt_rfc;
alignas(16) char mwt_rfc_buf[sizeof(wifi_rfc_dml_parameters_t) + MWT_PAD];
int    mwt_sys_calls, mwt_sys_ret, mwt_malloc_fail, mwt_allocs, mwt_frees;
char   mwt_sys_cmd[3][MWT_CMD_SZ];
size_t mwt_cmd_len;

#define M 1
#define O 2
/* name, type, old{chk,thr,max,dur,int}, old_en, new{chk,thr,max,dur,int}, new_en, rfc, sys_ret, malloc_fail */
mwt_case_t mwt_suite[] = {
    { "no_change",                   M, {5,100,200,10,2}, 0, {5,100,200,10,2}, 0, 1, 0, 0 },
    { "other_subdoc_ignored",        O, {5,100,200,10,2}, 0, {9,900,800,70,3}, 1, 1, 0, 0 },
    { "threshold_changed",           M, {5,100,200,10,2}, 0, {5,150,200,10,2}, 0, 1, 0, 0 },
    { "check_interval_changed",      M, {5,100,200,10,2}, 0, {7,100,200,10,2}, 0, 1, 0, 0 },
    { "maxlimit_changed",            M, {5,100,200,10,2}, 0, {5,100,250,10,2}, 0, 1, 0, 0 },
    { "duration_changed",            M, {5,100,200,10,2}, 0, {5,100,200,20,2}, 0, 1, 0, 0 },
    { "interval_changed_valid",      M, {5,100,200,10,2}, 0, {5,100,200,10,4}, 0, 1, 0, 0 },
    { "interval_equals_duration",    M, {5,100,200,10,2}, 0, {5,100,200,10,10}, 0, 1, 0, 0 },
    { "interval_exceeds_duration",   M, {5,100,200,10,2}, 0, {5,100,200,10,11}, 0, 1, 0, 0 },
    { "interval_same_duration_less", M, {5,100,200,10,20}, 0, {5,100,200,10,20}, 0, 1, 0, 0 },
    { "duration_shrinks_below_int",  M, {5,100,200,10,2}, 0, {5,100,200,1,2}, 0, 1, 0, 0 },
    { "enable_rfc_on_script_ok",     M, {5,100,200,10,2}, 0, {5,100,200,10,2}, 1, 1, 0, 0 },
    { "enable_rfc_on_script_fails",  M, {5,100,200,10,2}, 0, {5,100,200,10,2}, 1, 1, 1, 0 },
    { "enable_rfc_off",              M, {5,100,200,10,2}, 0, {5,100,200,10,2}, 1, 0, 0, 0 },
    { "disable_kills_both",          M, {5,100,200,10,2}, 1, {5,100,200,10,2}, 0, 1, 0, 0 },
    { "disable_kill_fails",          M, {5,100,200,10,2}, 1, {5,100,200,10,2}, 0, 1, 1, 0 },
    { "enable_unchanged_rfc_off",    M, {5,100,200,10,2}, 1, {5,100,200,10,2}, 1, 0, 0, 0 },
    { "malloc_fails",                M, {5,100,200,10,2}, 0, {9,900,800,70,3}, 1, 1, 0, 1 },
    { "all_zero_enable",             M, {5,100,200,10,2}, 0, {0,0,0,0,0},       1, 1, 0, 0 },
    { "all_change_enable",           M, {5,100,200,10,2}, 0, {1,2,3,40,4},      1, 1, 0, 0 },
    { "all_change_disable",          M, {5,100,200,10,2}, 1, {1,2,3,40,4},      0, 1, 0, 0 },
    { "enable_with_bad_interval",    M, {5,100,200,10,2}, 0, {5,100,200,10,11}, 1, 1, 0, 0 },
    { "cmd_values_int_max",          M, {5,100,200,10,2}, 0, {0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF}, 1, 1, 0, 0 },
    { "cmd_values_u32_max",          M, {5,100,200,10,2}, 0, {0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu}, 1, 1, 0, 0 },
    { NULL, 0, {0}, 0, {0}, 0, 0, 0, 0 }
};

void construct_memwraptool_event_webconfig_set_data_input(const mwt_case_t *tc)
{
    wifi_app_t *apps = (wifi_app_t *)mwt_apps_buf;
    webconfig_subdoc_data_t *doc = (webconfig_subdoc_data_t *)mwt_doc_buf;
    memset(mwt_apps_buf, 0, sizeof(mwt_apps_buf));
    memset(mwt_doc_buf, 0, sizeof(mwt_doc_buf));
    memwraptool_config_t *o = &apps->data.u.memwraptool;
    o->rss_check_interval = tc->old_v[0]; o->rss_threshold = tc->old_v[1]; o->rss_maxlimit = tc->old_v[2];
    o->heapwalk_duration = tc->old_v[3]; o->heapwalk_interval = tc->old_v[4]; o->enable = tc->old_en;
    doc->type = tc->type;
    memwraptool_config_t *n = &doc->u.decoded.config.global_parameters.memwraptool;
    n->rss_check_interval = tc->new_v[0]; n->rss_threshold = tc->new_v[1]; n->rss_maxlimit = tc->new_v[2];
    n->heapwalk_duration = tc->new_v[3]; n->heapwalk_interval = tc->new_v[4]; n->enable = tc->new_en;
    mwt_rfc.memwraptool_app_rfc = tc->rfc;
    mwt_sys_ret = tc->sys_ret; mwt_malloc_fail = tc->malloc_fail;
    mwt_sys_calls = 0; mwt_allocs = mwt_frees = 0; mwt_cmd_len = 0;
    memset(mwt_sys_cmd, 0, sizeof(mwt_sys_cmd));
}
