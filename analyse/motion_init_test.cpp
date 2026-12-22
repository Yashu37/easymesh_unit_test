/*
 * TEST RUNNER: motion_init_test
 *
 * Poisoned around the call: the caller-owned app structure past sizeof(wifi_app_t), the controller stand-in past its size and the csi app stand-in past its size.  dataElements[5] is an
 * internal array (ASan stack redzone; the registration stand-in copies num_elements elements out of it).  check() compares status, stored callbacks, queue balance, forwarded arguments and the
 * registered element table with an independent model.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sanitizer/asan_interface.h>
#include "mmi.h"
extern "C" void mmi_handler_ids(mmi_fn_t *v);

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mmi_app_buf[sizeof(wifi_app_t)], MMI_PAD);
    op(&mmi_ctrl_buf[sizeof(wifi_ctrl_t)], MMI_PAD);
    op(&mmi_csiapp_buf[sizeof(wifi_app_t)], MMI_PAD);
}

static int check(const mmi_case_t *tc, int ret)
{
    int ok = 1;
    wifi_app_t *a = (wifi_app_t *)mmi_app_buf;
    int expect_ok = !(tc->app_null || tc->ctrl_null || tc->csi_null || tc->q_fail || tc->appinit_ret != 0 || tc->open_rc != 0 || tc->reg_rc != 0);
    if (tc->app_null) { if (ret != -1) { printf("    status %d, expected -1 for a NULL app\n", ret); ok = 0; } return ok; }
    if (ret != (expect_ok ? 0 : -1)) { printf("    status %d, expected %d\n", ret, expect_ok ? 0 : -1); ok = 0; }
    if (!expect_ok && mmi_qlive != 0) { printf("    %d queue(s) still allocated after a failed init\n", mmi_qlive); ok = 0; }
    if (tc->ctrl_null || tc->csi_null) { if (mmi_qcreates != 0) { printf("    queues created before the csi app was found\n"); ok = 0; } return ok; }
    if (tc->q_fail == 1 && mmi_qcreates != 1) { printf("    queue_create called %d times, expected 1\n", mmi_qcreates); ok = 0; }
    if (tc->q_fail == 2 && mmi_qcreates != 2) { printf("    queue_create called %d times, expected 2\n", mmi_qcreates); ok = 0; }
    if (tc->q_fail) return ok;
    if (tc->appinit_ret != 0 || expect_ok || tc->open_rc || tc->reg_rc) {
        if (mmi_appinit_calls != 1 || mmi_appinit_flag != tc->flag || mmi_appinit_app != a) { printf("    app_init calls %d flag %u (expected 1, %u)\n", mmi_appinit_calls, mmi_appinit_flag, tc->flag); ok = 0; }
    }
    if (tc->appinit_ret != 0) { if (mmi_open_calls != 0) { printf("    bus opened after app_init failed\n"); ok = 0; } return ok; }
    if (mmi_open_calls != 1 || strcmp(mmi_open_name, "WifiAppsMotion") != 0) { printf("    bus_open calls %d name '%s'\n", mmi_open_calls, mmi_open_name); ok = 0; }
    if (tc->open_rc) { if (mmi_reg_calls != 0) { printf("    elements registered after bus_open failed\n"); ok = 0; } if (mmi_close_calls != 0) { printf("    bus_close called although bus_open failed\n"); ok = 0; } return ok; }
    if (mmi_reg_calls != 1 || mmi_reg_n != 5) { printf("    register calls %d, elements %d (expected 1, 5)\n", mmi_reg_calls, mmi_reg_n); ok = 0; }
    else {
        const char *nm[5] = { "Device.WiFi.X_RDK_CSI.{i}.", "Device.WiFi.X_RDK_CSI.{i}.data", "Device.WiFi.X_RDK_CSI.{i}.ClientMaclist", "Device.WiFi.X_RDK_CSI.{i}.Enable", "Device.WiFi.X_RDK_CSI.{i}.NumberOfEntries" };
        mmi_fn_t id[5]; mmi_handler_ids(id);
        int slot[5][2] = { {2, 0}, {4, 0}, {0, 1}, {0, 1}, {0, 1} };   /* handler slot, extra */
        for (int i = 0; i < 5; i++) {
            if (strcmp(mmi_reg_snap[i].name, nm[i]) != 0) { printf("    element %d name '%s'\n", i, mmi_reg_snap[i].name); ok = 0; }
        }
        if (mmi_reg_snap[0].cb[2] != id[0] || mmi_reg_snap[0].cb[3] != id[1]) { printf("    table row handlers wrong\n"); ok = 0; }
        if (mmi_reg_snap[1].cb[4] != id[2]) { printf("    event handler wrong\n"); ok = 0; }
        for (int i = 2; i < 5; i++) if (mmi_reg_snap[i].cb[0] != id[3]) { printf("    element %d getter wrong\n", i); ok = 0; }
        if (mmi_reg_snap[2].cb[1] != id[4] || mmi_reg_snap[3].cb[1] != id[4] || mmi_reg_snap[4].cb[1] != NULL) { printf("    setter handlers wrong\n"); ok = 0; }
        (void)slot;
    }
    if (tc->reg_rc) { if (mmi_close_calls != 1 || mmi_close_handle != &a->data.u.motion.handle) { printf("    bus handle opened by bus_open was not closed exactly once after the registration failed (close calls %d)\n", mmi_close_calls); ok = 0; } }
    else if (mmi_close_calls != 0) { printf("    bus_close called %d time(s) on a successful init\n", mmi_close_calls); ok = 0; }
    if (tc->reg_rc && tc->close_rc == 0 && a->data.u.motion.handle != 0) { printf("    stale bus handle 0x%x left in the app after a successful close (a retry would reuse the freed handle)\n", a->data.u.motion.handle); ok = 0; }
    if (tc->reg_rc && tc->close_rc != 0 && a->data.u.motion.handle != 0x77) { printf("    the handle was cleared although bus_close failed\n"); ok = 0; }
    if (expect_ok && a->data.u.motion.handle != 0x77) { printf("    the opened handle was lost on a successful init\n"); ok = 0; }
    if (expect_ok) {
        if (a->data.u.motion.csi_app != (wifi_app_t *)mmi_csiapp_buf) { printf("    csi_app not stored\n"); ok = 0; }
        if (!a->data.u.motion.csi_fns.csi_start_fn || !a->data.u.motion.csi_fns.csi_stop_fn) { printf("    start/stop callbacks not stored\n"); ok = 0; }
        if (a->data.u.motion.paused != 0) { printf("    paused not cleared\n"); ok = 0; }
        if (!a->data.u.motion.csi_data_queue || !a->data.u.motion.csi_session_queue || mmi_qlive != 2) { printf("    queues: live %d\n", mmi_qlive); ok = 0; }
        if (mmi_sig_calls != 1 || mmi_sig_num != SIGPIPE || mmi_sig_handler == NULL) { printf("    SIGPIPE handler not installed\n"); ok = 0; }
    }
    return ok;
}

extern "C" void run_all_tests_motion_init(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mmi_suite[i].test_name != NULL; i++) {
        mmi_case_t *tc = &mmi_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_motion_init_input(tc);
        poison(1);
        int ret = mmi_call(tc->app_null ? NULL : (wifi_app_t *)mmi_app_buf, tc->flag);
        poison(0);
        int ok = check(tc, ret);
        { wifi_app_t *a = (wifi_app_t *)mmi_app_buf; free(a->data.u.motion.csi_data_queue); free(a->data.u.motion.csi_session_queue); }   /* queues kept by a successful init (the runner owns them) */
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\nmotion_init: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
