/*
 * HANDLER: link_quality_init
 *
 * Copied VERBATIM from OneWifi source/apps/linkquality/wifi_linkquality.c (no
 * changes). Local array under test:
 *
 *     bus_data_element_t dataElements[1] = { {...} };  // fixed 1 entry
 *
 * It is a read-only registration table built from an initializer list;
 * num_elements = sizeof(dataElements)/sizeof(bus_data_element_t) = 1 is passed
 * to bus_reg_data_element_fn. Nothing indexes or writes into it, so there is
 * no out-of-bounds path (SAFE-by-construction). The function also writes five
 * scalar fields of app->data.u.linkquality.ignite (no array indexing).
 *
 * Scaffolding (NOT under test): app_init and the bus descriptor are stubs
 * driven by the lqi_* globals the runner/constructor set; the bus types are
 * local models.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "common.h"

#define wifi_util_info_print(m, ...)  do {} while (0)
#define wifi_util_error_print(m, ...) do {} while (0)

/* --- stubs --- */
static int app_init(wifi_app_t *app, unsigned int create_flag) { (void)app; (void)create_flag; lqi_app_init_calls++; return lqi_app_init_ret; }
static bus_error_t lqi_open(void *handle, const char *component)
{
    (void)handle; lqi_open_calls++; snprintf(lqi_open_name, sizeof(lqi_open_name), "%s", component);
    return lqi_bus_open_ret ? bus_error_general : bus_error_success;
}
static bus_error_t lqi_reg(void *handle, bus_data_element_t *elems, uint32_t num)
{
    lqi_reg_calls++; lqi_reg_n = (int)num; lqi_reg_handle = handle;
    if (num >= 1) {
        snprintf(lqi_reg_name, sizeof(lqi_reg_name), "%s", elems[0].full_name ? elems[0].full_name : "");
        lqi_reg_type = (int)elems[0].type; lqi_reg_fmt = (int)elems[0].data_model_prop.data_format;
    }
    return lqi_bus_reg_ret ? bus_error_general : bus_error_success;
}
static wifi_bus_desc_t lqi_desc = { lqi_open, lqi_reg, NULL };
static wifi_bus_desc_t *get_bus_descriptor(void) { return &lqi_desc; }

/* ================= VERBATIM from wifi_linkquality.c ================= */
int link_quality_init(wifi_app_t *app, unsigned int create_flag)
{
    char *component_name = "WifiLinkReport";
    int num_elements = 0;
    int rc = bus_error_success;

    bus_data_element_t dataElements[] = {
        { WIFI_QUALITY_LINKREPORT, bus_element_type_method,
            { NULL, NULL, NULL, NULL, NULL, NULL }, slow_speed, ZERO_TABLE,
            { bus_data_type_string, false, 0, 0, 0, NULL } } ,
    };

    if (app_init(app, create_flag) != 0) {
        return RETURN_ERR;
    }

    ignite_lq_state_t *ignite = &app->data.u.linkquality.ignite;
    ignite->last_score = 0.0;
    ignite->last_threshold = 0.0;
    ignite->score_log_timer_id = 0;
    ignite->last_service_state = -1;
    ignite->iteration_count = 0;

    rc = get_bus_descriptor()->bus_open_fn(&app->handle, component_name);
    if (rc != bus_error_success) {
        wifi_util_error_print(WIFI_APPS, "%s:%d bus: bus_open_fn open failed for component:%s, rc:%d\n",
            __func__, __LINE__, component_name, rc);
        return RETURN_ERR;
    }
    num_elements = (sizeof(dataElements)/sizeof(bus_data_element_t));
    if (get_bus_descriptor()->bus_reg_data_element_fn(&app->ctrl->handle, dataElements,
        num_elements) != bus_error_success) {
        wifi_util_error_print(WIFI_APPS, "%s:%d: failed to register Linkstats app data elements\n", __func__,
        __LINE__);
        return RETURN_ERR;
    }
    wifi_util_info_print(WIFI_APPS, "%s:%d: Linkstats app data elems registered\n", __func__,__LINE__);
    return RETURN_OK;
}
