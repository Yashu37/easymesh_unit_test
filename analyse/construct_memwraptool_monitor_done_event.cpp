/*
 * TEST CASES / CONSTRUCTOR: construct_memwraptool_monitor_done_event
 *
 * Inputs crossed: memwraptool RFC on / off, script call succeeding / failing (several non-zero codes), and the five settings (zero, typical,
 * one field at a time large, 0x7FFFFFFF, 0xFFFFFFFF).
 * Expected (CORRECT behaviour, independent model in the runner): RFC off -> RETURN_ERR and no script call; RFC on -> exactly one call of
 * "/usr/ccsp/wifi/Heapwalkcheckrss.sh <check> <threshold> <maxlimit> <duration> <interval> &" with the settings as unsigned decimals;
 * RETURN_OK when the script returns 0, RETURN_ERR otherwise.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mmd.h"

char mmd_cmd_slot[MMD_CMD_SZ + MMD_PAD];
alignas(16) char mmd_apps_buf[sizeof(wifi_app_t) + MMD_PAD];
alignas(16) char mmd_rfc_buf[sizeof(wifi_rfc_dml_parameters_t) + MMD_PAD];
wifi_rfc_dml_parameters_t *mmd_rfc = (wifi_rfc_dml_parameters_t *)mmd_rfc_buf;
int  mmd_sys_calls, mmd_sys_ret;
char mmd_sys_cmd[MMD_CMD_SZ];
size_t mmd_cmd_len;

/* name, v{check,thr,max,dur,int}, rfc, sys_ret */
mmd_case_t mmd_suite[] = {
    { "rfc_on_typical",          {5,100,200,10,2},   1, 0 },
    { "rfc_off",                 {5,100,200,10,2},   0, 0 },
    { "rfc_off_script_would_fail", {5,100,200,10,2}, 0, 1 },
    { "script_fails_1",          {5,100,200,10,2},   1, 1 },
    { "script_fails_minus_1",    {5,100,200,10,2},   1, -1 },
    { "script_fails_127",        {5,100,200,10,2},   1, 127 },
    { "all_zero",                {0,0,0,0,0},        1, 0 },
    { "all_one",                 {1,1,1,1,1},        1, 0 },
    { "check_interval_large",    {99999,100,200,10,2}, 1, 0 },
    { "threshold_large",         {5,4000000,200,10,2}, 1, 0 },
    { "maxlimit_large",          {5,100,4000000,10,2}, 1, 0 },
    { "duration_large",          {5,100,200,100000,2}, 1, 0 },
    { "interval_large",          {5,100,200,10,100000}, 1, 0 },
    { "all_int_max",             {0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF}, 1, 0 },
    { "all_int_max_plus_1",      {0x80000000u,0x80000000u,0x80000000u,0x80000000u,0x80000000u}, 1, 0 },
    { "all_u32_max",             {0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu}, 1, 0 },
    { "u32_max_script_fails",    {0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu,0xFFFFFFFFu}, 1, 1 },
    { NULL, {0}, 0, 0 }
};

void construct_memwraptool_monitor_done_event_input(const mmd_case_t *tc)
{
    wifi_app_t *apps = (wifi_app_t *)mmd_apps_buf;
    memset(mmd_apps_buf, 0, sizeof(mmd_apps_buf));
    memset(mmd_rfc_buf, 0, sizeof(mmd_rfc_buf));
    memwraptool_config_t *o = &apps->data.u.memwraptool;
    o->rss_check_interval = tc->v[0]; o->rss_threshold = tc->v[1]; o->rss_maxlimit = tc->v[2];
    o->heapwalk_duration = tc->v[3]; o->heapwalk_interval = tc->v[4]; o->enable = true;
    mmd_rfc->memwraptool_app_rfc = tc->rfc;
    mmd_sys_ret = tc->sys_ret; mmd_sys_calls = 0; mmd_cmd_len = 0;
    memset(mmd_sys_cmd, 0, sizeof(mmd_sys_cmd));
}
