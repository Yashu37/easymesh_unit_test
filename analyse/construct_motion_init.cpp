/*
 * TEST CASES / CONSTRUCTOR: construct_motion_init
 *
 * Inputs crossed: controller missing, csi app instance missing, the first / second queue_create failing, app_init failing, bus_open failing, bus element registration failing,
 * create_flag 0 / 1 / 0xFFFFFFFF, and (last) a NULL app pointer with everything else valid.
 * Expected (CORRECT behaviour, independent model in the runner): RETURN_OK only when everything succeeds (csi app / start / stop callbacks stored, paused cleared, two queues alive, create_flag
 * forwarded to app_init, component "WifiAppsMotion" opened, the five CSI data elements registered with their handlers, a SIGPIPE handler installed); every failure returns RETURN_ERR and leaves no
 * queue allocated; a failed element registration is reported as an error; a NULL app is rejected with RETURN_ERR.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mmi.h"

alignas(16) char mmi_app_buf[sizeof(wifi_app_t) + MMI_PAD];
alignas(16) char mmi_ctrl_buf[sizeof(wifi_ctrl_t) + MMI_PAD];
alignas(16) char mmi_csiapp_buf[sizeof(wifi_app_t) + MMI_PAD];
int  mmi_qlive, mmi_qcreates, mmi_ctrl_null, mmi_csi_null, mmi_q_fail, mmi_appinit_ret, mmi_open_rc, mmi_reg_rc;
int  mmi_appinit_calls; unsigned mmi_appinit_flag; void *mmi_appinit_app;
int  mmi_close_rc, mmi_close_calls; bus_handle_t *mmi_close_handle;
int  mmi_open_calls, mmi_reg_calls, mmi_reg_n, mmi_sig_calls, mmi_sig_num; void *mmi_sig_handler;
char mmi_open_name[64];
bus_data_element_t mmi_reg_snap[8];

/* name, ctrl_null, csi_null, q_fail, appinit_ret, open_rc, reg_rc, flag, app_null */
mmi_case_t mmi_suite[] = {
    { "success_flag_0",              0, 0, 0, 0, 0, 0, 0u, 0 },
    { "success_flag_1",              0, 0, 0, 0, 0, 0, 1u, 0 },
    { "success_flag_max",            0, 0, 0, 0, 0, 0, 0xFFFFFFFFu, 0 },
    { "ctrl_null",                   1, 0, 0, 0, 0, 0, 0u, 0 },
    { "ctrl_null_csi_null",          1, 1, 0, 0, 0, 0, 0u, 0 },
    { "csi_app_null",                0, 1, 0, 0, 0, 0, 0u, 0 },
    { "first_queue_create_fails",    0, 0, 1, 0, 0, 0, 0u, 0 },
    { "second_queue_create_fails",   0, 0, 2, 0, 0, 0, 0u, 0 },
    { "app_init_fails",              0, 0, 0, -1, 0, 0, 0u, 0 },
    { "app_init_fails_flag_1",       0, 0, 0, 5, 0, 0, 1u, 0 },
    { "bus_open_fails",              0, 0, 0, 0, 1, 0, 0u, 0 },
    { "bus_open_fails_negative_rc",  0, 0, 0, 0, -1, 0, 0u, 0 },
    { "bus_register_fails",          0, 0, 0, 0, 0, 1, 0u, 0, 0 },
    { "bus_register_fails_flag_1",   0, 0, 0, 0, 0, 1, 1u, 0 },
    { "bus_register_fails_close_fails", 0, 0, 0, 0, 0, 1, 0u, 0, 1 },
    { "bus_register_fails_close_fails_negative", 0, 0, 0, 0, 0, -1, 0u, 0, -5 },
    /* inputs that crashed the original */
    { "rej_app_null",                 0, 0, 0, 0, 0, 0, 0u, 1 },
    { "rej_app_null_open_fails", 0, 0, 0, 0, 1, 0, 0u, 1 },
    { NULL, 0, 0, 0, 0, 0, 0, 0u, 0, 0 }
};

void construct_motion_init_input(const mmi_case_t *tc)
{
    memset(mmi_app_buf, 0, sizeof(mmi_app_buf)); memset(mmi_ctrl_buf, 0, sizeof(mmi_ctrl_buf)); memset(mmi_csiapp_buf, 0, sizeof(mmi_csiapp_buf));
    mmi_qlive = mmi_qcreates = 0; mmi_appinit_calls = 0; mmi_appinit_flag = 0; mmi_appinit_app = NULL;
    mmi_close_calls = 0; mmi_close_handle = NULL; mmi_open_calls = mmi_reg_calls = mmi_reg_n = mmi_sig_calls = mmi_sig_num = 0; mmi_sig_handler = NULL; mmi_open_name[0] = 0;
    memset(mmi_reg_snap, 0, sizeof(mmi_reg_snap));
    mmi_ctrl_null = tc->ctrl_null; mmi_csi_null = tc->csi_null; mmi_q_fail = tc->q_fail;
    mmi_appinit_ret = tc->appinit_ret; mmi_open_rc = tc->open_rc; mmi_reg_rc = tc->reg_rc; mmi_close_rc = tc->close_rc;
}
