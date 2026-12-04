/*
 * TEST CASES / CONSTRUCTOR: construct_link_quality_init
 * Caller-owned buffers: lqi_app_buf (the wifi_app written by link_quality_init)
 * and lqi_ctrl_buf (256-byte ctrl->handle stand-in whose address is passed to
 * the bus registration); the runner poisons the LQI_PAD tail of each.
 * The ignite state is pre-filled with stale values so the five resets are
 * visible; ignite_service_status is left untouched by the function.
 *
 * Cases: ok, app_init_fail, bus_open_fail, bus_reg_fail.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "common.h"

alignas(16) char lqi_app_buf[sizeof(struct wifi_app) + LQI_PAD];
alignas(16) char lqi_ctrl_buf[256 + LQI_PAD];
int lqi_app_init_ret, lqi_bus_open_ret, lqi_bus_reg_ret;
int lqi_app_init_calls, lqi_open_calls, lqi_reg_calls, lqi_reg_n, lqi_reg_type, lqi_reg_fmt;
char lqi_reg_name[128], lqi_open_name[64];
void *lqi_reg_handle;

lv_lqi_test_case_t link_quality_init_suite[] = {
    /* name            appinit open reg | ret open reg state_reset */
    { "ok",               0,    0,   0,    0,   1,  1,  1 },
    { "app_init_fail",   -1,    0,   0,   -1,   0,  0,  0 },
    { "bus_open_fail",    0,    1,   0,   -1,   1,  0,  1 },
    { "bus_reg_fail",     0,    0,   1,   -1,   1,  1,  1 },
    { NULL, 0,0,0,0,0,0,0 }  /* sentinel */
};

void construct_link_quality_init_input(const lv_lqi_test_case_t *tc)
{
    memset(lqi_app_buf, 0, sizeof(lqi_app_buf));
    memset(lqi_ctrl_buf, 0, sizeof(lqi_ctrl_buf));
    lqi_app_init_ret = tc->app_init_ret; lqi_bus_open_ret = tc->bus_open_ret; lqi_bus_reg_ret = tc->bus_reg_ret;
    lqi_app_init_calls = lqi_open_calls = lqi_reg_calls = 0;
    lqi_reg_n = 0; lqi_reg_type = lqi_reg_fmt = -1; lqi_reg_name[0] = lqi_open_name[0] = 0; lqi_reg_handle = NULL;

    struct wifi_app *app = (struct wifi_app *)lqi_app_buf;
    app->ctrl = (decltype(app->ctrl))lqi_ctrl_buf;   /* so &app->ctrl->handle is valid */
    ignite_lq_state_t *ig = &app->data.u.linkquality.ignite;
    ig->last_score = 9.9; ig->last_threshold = 7.7; ig->score_log_timer_id = 42;
    ig->last_service_state = 5; ig->iteration_count = 11;
    snprintf(ig->ignite_service_status, sizeof(ig->ignite_service_status), "stale");
}
