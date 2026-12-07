/*
 * HANDLER: memwraptool_event_webconfig_set_data
 *
 * Function copied VERBATIM from OneWifi source/apps/memwraptool/wifi_memwraptool.c (only "static" is kept; mwt_call() below exposes it).
 * No fixes.  Local array: cmd[256] <- snprintf(cmd, sizeof(cmd), "/usr/ccsp/wifi/Heapwalkcheckrss.sh %d %d %d %d %d &", ...) (bounded).
 * Redirect: snprintf() -> mwt_snprintf(): real vsnprintf into a runner slot of the SAME size (256), copied back; the RUNNER poisons
 * the slot past 256 and the apps / subdoc / rfc stand-ins.  malloc/free are counted (mwt_malloc may fail on request).
 * Scaffolding (not the function under test): print macros, get_wifi_db_rfc_parameters(), get_stubs_descriptor()->v_secure_system_fn.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "mwt.h"

#define WIFI_MEMWRAPTOOL 0
#define RETURN_ERR -1
#define RETURN_OK   0
#define webconfig_subdoc_type_memwraptool MWT_SUBDOC_MEMWRAPTOOL

static void mwt_print(int module, const char *fmt, ...)
{ char sc[1024]; va_list ap; (void)module; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mwt_print
#define wifi_util_error_print mwt_print
#define wifi_util_info_print  mwt_print

static wifi_rfc_dml_parameters_t *get_wifi_db_rfc_parameters(void) { return &mwt_rfc; }
static int mwt_v_secure_system(const char *cmd)
{ if (mwt_sys_calls < 3) snprintf(mwt_sys_cmd[mwt_sys_calls], MWT_CMD_SZ, "%s", cmd); mwt_sys_calls++; return mwt_sys_ret; }
typedef struct { int (*v_secure_system_fn)(const char *); } stubs_descriptor_t;
static stubs_descriptor_t mwt_stubs = { mwt_v_secure_system };
static stubs_descriptor_t *get_stubs_descriptor(void) { return &mwt_stubs; }

static void *mwt_malloc(size_t n) { if (mwt_malloc_fail) return NULL; mwt_allocs++; return malloc(n); }
static void mwt_free(void *p) { if (p) mwt_frees++; free(p); }
#define malloc mwt_malloc
#define free   mwt_free

/* redirect: write cmd into a runner slot of the same size */
static int mwt_snprintf(char *out, size_t sz, const char *fmt, ...)
{
    if (sz != MWT_CMD_SZ) { va_list a; int r; va_start(a, fmt); r = vsnprintf(out, sz, fmt, a); va_end(a); return r; }
    int r; va_list ap;
    memset(mwt_cmd_slot, 0, sz);
    va_start(ap, fmt); r = vsnprintf(mwt_cmd_slot, sz, fmt, ap); va_end(ap);
    memcpy(out, mwt_cmd_slot, sz);
    mwt_cmd_len = strnlen(mwt_cmd_slot, sz);
    return r;
}
#define snprintf(o, n, ...) mwt_snprintf((o), (n), __VA_ARGS__)

/* --- copied verbatim from source/apps/memwraptool/wifi_memwraptool.c --- */
static int memwraptool_event_webconfig_set_data(wifi_app_t *apps, void *arg, int sub_type)
{
    char cmd[256];
    memwraptool_config_t *memwraptool_config = NULL;
    webconfig_subdoc_data_t *doc = (webconfig_subdoc_data_t *)arg;
    webconfig_subdoc_decoded_data_t *decoded_params = NULL;
    wifi_rfc_dml_parameters_t *rfc_pcfg = (wifi_rfc_dml_parameters_t *)get_wifi_db_rfc_parameters();

    decoded_params = &doc->u.decoded;
    if (decoded_params == NULL) {
        wifi_util_error_print(WIFI_MEMWRAPTOOL, "%s:%d Decoded data is NULL\n", __func__, __LINE__);
        return RETURN_ERR;
    }
    wifi_util_dbg_print(WIFI_MEMWRAPTOOL, "%s:%d Entering and subdoc type is %d\n", __func__,
        __LINE__, doc->type);
    switch (doc->type) {
    case webconfig_subdoc_type_memwraptool:
        memwraptool_config = (memwraptool_config_t *)malloc(sizeof(memwraptool_config_t));
        if (memwraptool_config == NULL) {
            wifi_util_error_print(WIFI_MEMWRAPTOOL, "%s:%d memwraptool_config is NULL\n", __func__,
                __LINE__);
            return RETURN_ERR;
        }
        memcpy(memwraptool_config, &decoded_params->config.global_parameters.memwraptool,
            sizeof(memwraptool_config_t));
        wifi_util_dbg_print(WIFI_MEMWRAPTOOL,
            "%s:%d Received memwraptool configurations rss_threshold %d, rss_check_interval %d, "
            "rss_maxlimit %d, heapwalk_duration %d, heapwalk_interval %d\n",
            __func__, __LINE__, memwraptool_config->rss_threshold,
            memwraptool_config->rss_check_interval, memwraptool_config->rss_maxlimit,
            memwraptool_config->heapwalk_duration, memwraptool_config->heapwalk_interval);
        if (apps->data.u.memwraptool.rss_threshold != memwraptool_config->rss_threshold) {
            apps->data.u.memwraptool.rss_threshold = memwraptool_config->rss_threshold;
        }
        if (apps->data.u.memwraptool.rss_check_interval != memwraptool_config->rss_check_interval) {
            apps->data.u.memwraptool.rss_check_interval = memwraptool_config->rss_check_interval;
        }
        if (apps->data.u.memwraptool.rss_maxlimit != memwraptool_config->rss_maxlimit) {
            apps->data.u.memwraptool.rss_maxlimit = memwraptool_config->rss_maxlimit;
        }
        if (apps->data.u.memwraptool.heapwalk_duration != memwraptool_config->heapwalk_duration) {
            apps->data.u.memwraptool.heapwalk_duration = memwraptool_config->heapwalk_duration;
        }
        if (apps->data.u.memwraptool.heapwalk_interval != memwraptool_config->heapwalk_interval) {
            if (memwraptool_config->heapwalk_duration < memwraptool_config->heapwalk_interval) {
                wifi_util_error_print(WIFI_MEMWRAPTOOL,
                    "%s:%d heapwalk_duration %d is less than heapwalk_interval %d\n", __func__,
                    __LINE__, memwraptool_config->heapwalk_duration,
                    memwraptool_config->heapwalk_interval);
                free(memwraptool_config);
                return RETURN_ERR;
            }
            apps->data.u.memwraptool.heapwalk_interval = memwraptool_config->heapwalk_interval;
        }
        if (apps->data.u.memwraptool.enable != memwraptool_config->enable) {
            if (memwraptool_config->enable == true) {
                if (rfc_pcfg->memwraptool_app_rfc == false) {
                    wifi_util_error_print(WIFI_MEMWRAPTOOL,
                        "%s:%d memwraptool_app_rfc is disabled\n", __func__, __LINE__);
                    free(memwraptool_config);
                    return RETURN_ERR;
                }
                snprintf(cmd, sizeof(cmd), "/usr/ccsp/wifi/Heapwalkcheckrss.sh %d %d %d %d %d &",
                    memwraptool_config->rss_check_interval, memwraptool_config->rss_threshold,
                    memwraptool_config->rss_maxlimit, memwraptool_config->heapwalk_duration,
                    memwraptool_config->heapwalk_interval);
                int ret = get_stubs_descriptor()->v_secure_system_fn(cmd);
                if (ret == 0) {
                    wifi_util_info_print(WIFI_MEMWRAPTOOL,
                        "%s:%d Heapwalkscheckrss.sh script executed successfully\r\n", __func__,
                        __LINE__);
                }
            } else {
                int ret = get_stubs_descriptor()->v_secure_system_fn("killall Heapwalkcheckrss.sh");
                int ret1 = get_stubs_descriptor()->v_secure_system_fn("killall HeapwalkField.sh");
                if ((ret == 0) && (ret1 == 0)) {
                    wifi_util_info_print(WIFI_MEMWRAPTOOL,
                        "%s:%d Heapwalkcheckrss.sh and HeapwalkField.sh script killed "
                        "successfully\r\n",
                        __func__, __LINE__);
                }
            }
            apps->data.u.memwraptool.enable = memwraptool_config->enable;
        }
        break;
    default:
        wifi_util_dbg_print(WIFI_MEMWRAPTOOL, "%s:%d Invalid subdoc type %d\n", __func__, __LINE__,
            doc->type);
        break;
    }
    free(memwraptool_config);
    return RETURN_OK;
}

extern "C" int mwt_call(wifi_app_t *apps, void *arg) { return memwraptool_event_webconfig_set_data(apps, arg, 0); }
