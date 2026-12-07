/*
 * HANDLER: memwraptool_monitor_done_event
 *
 * Function copied VERBATIM from OneWifi source/apps/memwraptool/wifi_memwraptool.c (only "static" is kept; mmd_call() exposes it).
 * No fixes.  Local array: cmd[256] <- snprintf(cmd, sizeof(cmd), "/usr/ccsp/wifi/Heapwalkcheckrss.sh %d %d %d %d %d &", ...) (bounded).
 * Redirect: snprintf() -> mmd_snprintf(): real vsnprintf into a runner slot of the SAME size (256), copied back; the RUNNER poisons the
 * slot past 256 and the apps / rfc stand-ins.  Scaffolding: print macros, get_wifi_db_rfc_parameters(), get_stubs_descriptor()->v_secure_system_fn.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "mmd.h"

#define WIFI_MEMWRAPTOOL 0
#define RETURN_ERR -1
#define RETURN_OK   0
#define FALSE false

static void mmd_print(int module, const char *fmt, ...)
{ char sc[1024]; va_list ap; (void)module; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_error_print mmd_print
#define wifi_util_info_print  mmd_print

static wifi_rfc_dml_parameters_t *get_wifi_db_rfc_parameters(void) { return mmd_rfc; }
static int mmd_v_secure_system(const char *cmd)
{ snprintf(mmd_sys_cmd, MMD_CMD_SZ, "%s", cmd); mmd_sys_calls++; return mmd_sys_ret; }
typedef struct { int (*v_secure_system_fn)(const char *); } stubs_descriptor_t;
static stubs_descriptor_t mmd_stubs = { mmd_v_secure_system };
static stubs_descriptor_t *get_stubs_descriptor(void) { return &mmd_stubs; }

static int mmd_snprintf(char *out, size_t sz, const char *fmt, ...)
{
    if (sz != MMD_CMD_SZ) { va_list a; int r; va_start(a, fmt); r = vsnprintf(out, sz, fmt, a); va_end(a); return r; }
    int r; va_list ap;
    memset(mmd_cmd_slot, 0, sz);
    va_start(ap, fmt); r = vsnprintf(mmd_cmd_slot, sz, fmt, ap); va_end(ap);
    memcpy(out, mmd_cmd_slot, sz);
    mmd_cmd_len = strnlen(mmd_cmd_slot, sz);
    return r;
}
#define snprintf(o, n, ...) mmd_snprintf((o), (n), __VA_ARGS__)

/* --- copied verbatim from source/apps/memwraptool/wifi_memwraptool.c --- */
static int memwraptool_monitor_done_event(wifi_app_t *apps)
{
    char cmd[256];
    wifi_rfc_dml_parameters_t *rfc_pcfg = (wifi_rfc_dml_parameters_t *)get_wifi_db_rfc_parameters();
    int ret = 0;

    if (rfc_pcfg->memwraptool_app_rfc == FALSE) {
        wifi_util_error_print(WIFI_MEMWRAPTOOL, "%s:%d memwraptool_app_rfc is disabled\n", __func__,
            __LINE__);
        return RETURN_ERR;
    }
    snprintf(cmd, sizeof(cmd), "/usr/ccsp/wifi/Heapwalkcheckrss.sh %d %d %d %d %d &",
        apps->data.u.memwraptool.rss_check_interval, apps->data.u.memwraptool.rss_threshold,
        apps->data.u.memwraptool.rss_maxlimit, apps->data.u.memwraptool.heapwalk_duration,
        apps->data.u.memwraptool.heapwalk_interval);
    ret = get_stubs_descriptor()->v_secure_system_fn(cmd);
    if (ret == 0) {
        wifi_util_info_print(WIFI_MEMWRAPTOOL,
            "%s:%d Heapwalkscheckrss.sh script executed successfully\r\n", __func__, __LINE__);
    } else {
        wifi_util_error_print(WIFI_MEMWRAPTOOL,
            "%s:%d Heapwalkscheckrss.sh script execution failed after monitor init\n", __func__,
            __LINE__);
        return RETURN_ERR;
    }
    return RETURN_OK;
}

extern "C" int mmd_call(wifi_app_t *apps) { return memwraptool_monitor_done_event(apps); }
