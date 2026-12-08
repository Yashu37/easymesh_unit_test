/*
 * HANDLER: off_chan_scan_init
 *
 * off_chan_scan_init and get_wifi_ocs are copied VERBATIM from OneWifi source/apps/ocs/wifi_ocs.c except the marked fix blocks (start fix N / end fix N), is_radio_band_5G verbatim from source/utils/wifi_util.c.  Local array: countryStr[64]
 * filled by snprintf(countryStr, sizeof(wifiCountryMapMembers[radioOperation->countryCode].countryStr), "%s", wifiCountryMapMembers[radioOperation->countryCode].countryStr): the bound is the 4-byte
 * member size, the INDEX is radioOperation->countryCode (no range check); countryStr is an auto array (ASan stack redzones) and the country table is a global array (global redzones).  The RUNNER
 * poisons the manager, controller, app and radio operation stand-ins past their sizes (the app block ends right after ocs[MAX_NUM_RADIOS - 1], so ocs[radio_index] with radio_index >= 3 lands in
 * poison).  Scaffolding: recorders for the scheduler / monitor push, ccsp trace function pointers, get_app_by_inst (reads the apps manager like the real hash lookup).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "moc.h"

#define WIFI_OCS 0
#define RETURN_OK 0
#define RETURN_ERR -1
#define TRUE true
#define FALSE false
#define BOOL bool
#define OFFCHAN_DEFAULT_NSCAN_IN_SEC 10800
#define MAX_WIFI_COUNTRYCODE MOC_NCC      /* stand-in table size (the real table has 252 entries) */
#define SEC_TO_MILLISEC 1000
#define WIFI_FREQUENCY_5_BAND 2
#define WIFI_FREQUENCY_5L_BAND 4
#define WIFI_FREQUENCY_5H_BAND 8
#define __FUNCTION__ __func__
typedef enum { wifi_app_inst_ocs = 7 } wifi_app_inst_t;
static void moc_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   moc_print
#define wifi_util_info_print  moc_print
#define wifi_util_error_print moc_print
static void moc_rec(const char *fmt, ...) { if (moc_ncalls < 16) { va_list ap; va_start(ap, fmt); vsnprintf(moc_calls[moc_ncalls], 96, fmt, ap); va_end(ap); } moc_ncalls++; }
static void moc_trace(const char *fmt, ...) { char sc[2048]; va_list ap; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
static wifi_mgr_t *get_wifimgr_obj(void) { if (moc_mgr_null) return NULL; wifi_mgr_t *m = (wifi_mgr_t *)moc_mgr_buf; m->wifi_ccsp.desc.CcspTraceDebugRdkb_fn = m->wifi_ccsp.desc.CcspTraceErrorRdkb_fn = m->wifi_ccsp.desc.CcspTraceInfoRdkb_fn = moc_trace; return m; }
static wifi_ctrl_t *get_wifictrl_obj(void) { return moc_ctrl_null ? NULL : (wifi_ctrl_t *)moc_ctrl_buf; }
static wifi_app_t *get_app_by_inst(wifi_apps_mgr_t *m, int inst) { volatile int d = m->dummy; (void)d; (void)inst; return (wifi_app_t *)moc_app_buf; }   /* the real lookup reads the apps manager */
static wifi_radio_operationParam_t *getRadioOperationParam(UINT idx) { if (idx >= MAX_NUM_RADIOS || moc_oper_null) return NULL; return (wifi_radio_operationParam_t *)moc_oper_buf; }
static int scheduler_add_timer_task(void *sched, bool hp, int *id, int (*cb)(void *), void *arg, UINT interval, UINT rep, UINT x) { *id = MOC_SCHED_ID; moc_rec("ADD:%u", interval); return 0; }
static int scheduler_cancel_timer_task(void *sched, int id) { moc_rec("CANCEL:%d", id); return 0; }
static int print_ocs_state(void *arg) { return 0; }
static int push_ocs_config_event_to_monitor_queue(wifi_mon_stats_request_state_t st, unsigned int idx) { moc_rec("PUSH:%d:%u", (int)st, idx); return moc_push_ret; }

/* --- copied verbatim from source/utils/wifi_util.c --- */
static BOOL is_radio_band_5G(int band)
{
    if (band == WIFI_FREQUENCY_5_BAND || band == WIFI_FREQUENCY_5L_BAND || band == WIFI_FREQUENCY_5H_BAND) {
        return TRUE;
    }
    return FALSE;
}

/* --- copied verbatim from source/apps/ocs/wifi_ocs.c --- */
static off_channel_param_t *get_wifi_ocs(unsigned int radioIndex)
{
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    wifi_apps_mgr_t *apps_mgr;
    wifi_app_t *wifi_app =  NULL;

    apps_mgr = &ctrl->apps_mgr;
    if (apps_mgr == NULL){
        return NULL;
    }

    wifi_app = get_app_by_inst(apps_mgr, wifi_app_inst_ocs);
    if (wifi_app == NULL) {
        return NULL;
    }

    return &wifi_app->data.u.ocs[radioIndex];
}

static int off_chan_scan_init (unsigned int radio_index)
{
    wifi_util_info_print(WIFI_OCS,"%s:%d: Running Off_channel_scan for %u\n", __func__, __LINE__, radio_index);
    wifi_mgr_t *g_wifi_mgr = get_wifimgr_obj();
    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    off_channel_param_t *ocs_cfg = NULL;
    ULONG Tscan = 0, Nscan = 0, Tidle = 0;

    /* ---------- start fix 1: g_wifi_mgr / ctrl were dereferenced (get_wifi_ocs reads the controller, g_wifi_mgr->rfc_dml_parameters) before any NULL check; the ctrl == NULL check further down was unreachable ---------- */
    if (g_wifi_mgr == NULL || ctrl == NULL) {
        wifi_util_error_print(WIFI_OCS,"%s:%d: manager or ctrl is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    /* ---------- end fix 1 */
    /* ---------- start fix 2: radio_index indexed ocs[] (get_wifi_ocs) and radio_config[] without a range check ---------- */
    if (radio_index >= MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_OCS,"%s:%d: invalid radio index %u\n", __func__, __LINE__, radio_index);
        return RETURN_ERR;
    }
    ocs_cfg = get_wifi_ocs(radio_index);
    if (ocs_cfg == NULL) {
        wifi_util_error_print(WIFI_OCS,"%s:%d: ocs config is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    /* ---------- end fix 2 */

    bool dfs_enable = g_wifi_mgr->rfc_dml_parameters.dfs_rfc;
    bool dfs_boot = g_wifi_mgr->rfc_dml_parameters.dfsatbootup_rfc;
    bool dfs = (dfs_enable | dfs_boot); /* checking if dfs is enabled in run time or boot up */
    ocs_cfg->off_scan_rfc = g_wifi_mgr->rfc_dml_parameters.wifi_offchannelscan_app_rfc;
    Tscan = ocs_cfg->TscanMsec;
    Nscan = ocs_cfg->NscanSec;
    Tidle = ocs_cfg->TidleSec;

    g_wifi_mgr->wifi_ccsp.desc.CcspTraceDebugRdkb_fn("Off_channel_scan feature RFC = %d; TScan = %lu; NScan = %lu; Tidle = %lu; DFS:%d\n", ocs_cfg->off_scan_rfc, Tscan, ((Nscan != 0)?((24*3600)/Nscan):Nscan), Tidle, dfs);

    if (!(is_radio_band_5G(g_wifi_mgr->radio_config[radio_index].oper.band))) {
        g_wifi_mgr->wifi_ccsp.desc.CcspTraceErrorRdkb_fn("Off_channel_scan Cannot run for radio index: %d as feature for the same is not developed yet\n",radio_index + 1);
        return RETURN_OK;
    }

    if (ctrl == NULL) {
        wifi_util_error_print(WIFI_OCS,"%s:%d: ctrl is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    /*Checking if rfc is disabled or if any one of the params are 0; if yes, scan is aborted*/
    if (!ocs_cfg->off_scan_rfc || Tscan == 0 || Nscan == 0 || Tidle == 0) {
        g_wifi_mgr->wifi_ccsp.desc.CcspTraceInfoRdkb_fn("Off_channel_scan feature is disabled returning RFC = %d; TScan = %lu; NScan = %lu; Tidle = %lu\n", ocs_cfg->off_scan_rfc, Tscan, ((Nscan != 0)? ((24*3600)/Nscan):Nscan), Tidle);
        if ((ocs_cfg->curr_off_channel_scan_period != (int) Nscan) && (Nscan != 0)) {
            ocs_cfg->curr_off_channel_scan_period = Nscan;
        }
        else {
            ocs_cfg->curr_off_channel_scan_period = OFFCHAN_DEFAULT_NSCAN_IN_SEC;
        }

        if (ocs_cfg->ocs_scheduler_id == 0) {
            UINT ocs_scheduler_interval = (((int) ocs_cfg->curr_off_channel_scan_period) * SEC_TO_MILLISEC);

            scheduler_add_timer_task(ctrl->sched, FALSE, &ocs_cfg->ocs_scheduler_id, print_ocs_state, NULL, ocs_scheduler_interval, 0, 0);
            push_ocs_config_event_to_monitor_queue(mon_stats_request_state_stop, radio_index);
        }
        return RETURN_OK;
    }

    //Getting primary channel and country code
    wifi_radio_operationParam_t* radioOperation = getRadioOperationParam(radio_index);
    if (radioOperation == NULL) {
        wifi_util_error_print(WIFI_OCS, "%s:%d: radioOperation is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    UINT prim_chan = radioOperation->channel;
    /* ---------- start fix 3: countryCode indexed wifiCountryMapMembers[] without a range check ---------- */
    if ((int)radioOperation->countryCode < 0 || (int)radioOperation->countryCode >= MAX_WIFI_COUNTRYCODE) {
        wifi_util_error_print(WIFI_OCS, "%s:%d: invalid country code %d\n", __func__, __LINE__, (int)radioOperation->countryCode);
        return RETURN_ERR;
    }
    /* ---------- end fix 3 */
    char countryStr[64] = {0};
    snprintf(countryStr, sizeof(wifiCountryMapMembers[radioOperation->countryCode].countryStr),"%s", wifiCountryMapMembers[radioOperation->countryCode].countryStr);
    wifi_util_dbg_print(WIFI_OCS,"%s:%d Off_channel_scan Country Code:%s prim_chan:%u\n", __func__, __LINE__, countryStr, prim_chan);

    //If DFS enabled and country code is not US, CA or GB; the scan should not run for 5GHz radio. Possible updates might be required for GW using two 5G radios
    /* ---------- start fix 4: !(a || b || c) is true only when the country is US, CA and GB at the same time (never), so the skip branch was dead -> skip when it is none of them ---------- */
    if (dfs && (strncmp(countryStr, "US", 2) && strncmp(countryStr, "CA", 2) && strncmp(countryStr, "GB", 2))) {
    /* ---------- end fix 4 */
        g_wifi_mgr->wifi_ccsp.desc.CcspTraceErrorRdkb_fn("Getting country code %s; skipping the scan!\n", countryStr);

        if ((ocs_cfg->curr_off_channel_scan_period != (int) Nscan) && (Nscan != 0)) {
            ocs_cfg->curr_off_channel_scan_period = Nscan;
        }
        else {
            ocs_cfg->curr_off_channel_scan_period = OFFCHAN_DEFAULT_NSCAN_IN_SEC;
        }

        if (ocs_cfg->ocs_scheduler_id == 0) {
            UINT ocs_scheduler_interval = (((int) ocs_cfg->curr_off_channel_scan_period) * SEC_TO_MILLISEC);
            scheduler_add_timer_task(ctrl->sched, FALSE, &ocs_cfg->ocs_scheduler_id, print_ocs_state, NULL, ocs_scheduler_interval, 0, 0);
            push_ocs_config_event_to_monitor_queue(mon_stats_request_state_stop, radio_index);
        }
        return RETURN_OK;
    }
    g_wifi_mgr->wifi_ccsp.desc.CcspTraceInfoRdkb_fn("Off_channel_scan DFS:%d and country code is %s\n", dfs, countryStr);

    if (push_ocs_config_event_to_monitor_queue(mon_stats_request_state_start, radio_index) != RETURN_OK) {
        g_wifi_mgr->wifi_ccsp.desc.CcspTraceErrorRdkb_fn("Off_channel_scan failed to push the event\n");
        wifi_util_error_print(WIFI_OCS, "Off_channel_scan failed to push the event\n");
        return RETURN_ERR;
    }
    if (ocs_cfg->ocs_scheduler_id != 0){
        scheduler_cancel_timer_task(ctrl->sched, ocs_cfg->ocs_scheduler_id);
        ocs_cfg->ocs_scheduler_id = 0;
    }

    return RETURN_OK;
}

extern "C" int moc_call(unsigned int idx) { return off_chan_scan_init(idx); }
