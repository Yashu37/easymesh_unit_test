/*
 * TEST RUNNER: link_quality_init
 *
 * Poisoned around the call:
 *   - the caller's wifi_app (lqi_app_buf) past sizeof(struct wifi_app);
 *   - the ctrl->handle stand-in (lqi_ctrl_buf) past its 256 bytes.
 * dataElements[1] is an internal stack array (ASan stack redzones guard it);
 * it is read-only and the registration count is sizeof/sizeof = 1.
 *
 * PASS = return code, bus open / register call counts, the registered element
 * (count 1, name "Device.WiFi.LinkReport", method type, string format, ctrl
 * handle address) and the ignite state reset match the case.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "common.h"

int link_quality_init(wifi_app_t *app, unsigned int create_flag);

int test_link_quality_init(const lv_lqi_test_case_t *tc)
{
    /* POISON */
    __asan_poison_memory_region(&lqi_app_buf[sizeof(struct wifi_app)], LQI_PAD);
    __asan_poison_memory_region(&lqi_ctrl_buf[256], LQI_PAD);

    int ret = link_quality_init((wifi_app_t *)lqi_app_buf, 0);

    /* UNPOISON */
    __asan_unpoison_memory_region(&lqi_ctrl_buf[256], LQI_PAD);
    __asan_unpoison_memory_region(&lqi_app_buf[sizeof(struct wifi_app)], LQI_PAD);

    ignite_lq_state_t *ig = &((struct wifi_app *)lqi_app_buf)->data.u.linkquality.ignite;
    int reset = ig->last_score == 0.0 && ig->last_threshold == 0.0 && ig->score_log_timer_id == 0 &&
                ig->last_service_state == -1 && ig->iteration_count == 0;
    int ok = (ret == tc->want_ret) && (lqi_app_init_calls == 1) && (lqi_open_calls == tc->want_open) &&
             (lqi_reg_calls == tc->want_reg) && (reset == tc->want_state_reset) &&
             strcmp(ig->ignite_service_status, "stale") == 0;
    if (tc->want_open) ok = ok && strcmp(lqi_open_name, "WifiLinkReport") == 0;
    if (tc->want_reg)
        ok = ok && lqi_reg_n == 1 && strcmp(lqi_reg_name, "Device.WiFi.LinkReport") == 0 &&
             lqi_reg_type == 2 && lqi_reg_fmt == 3 && lqi_reg_handle == (void *)lqi_ctrl_buf;
    printf("    ret=%d (want %d) open=%d reg=%d n=%d name=\"%s\" reset=%d\n", ret, tc->want_ret,
           lqi_open_calls, lqi_reg_calls, lqi_reg_n, lqi_reg_name, reset);
    return ok;
}

void run_all_tests_link_quality_init(void)
{
    for (int i = 0; link_quality_init_suite[i].test_name != NULL; i++) {
        lv_lqi_test_case_t *test = &link_quality_init_suite[i];
        printf("--- Running Test: %s ---\n", test->test_name);
        construct_link_quality_init_input(test);
        int pass = test_link_quality_init(test);
        if (pass) printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
        else      printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
}
