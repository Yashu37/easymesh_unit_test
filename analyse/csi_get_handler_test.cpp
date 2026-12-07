/*
 * TEST RUNNER: csi_get_handler_test
 *
 * Poisoned around the call: the tmp_cli_list slot past 128 and the mac_str slot past 18 (the handler appends / formats through the redirected
 * strncat / snprintf inside those slots), and the raw_data_t / user data stand-ins past their sizes.  parameter[200] (sscanf "%199s") and the
 * malloc'ed output string are guarded by ASan's interceptors / redzones.  check() compares the status, the output type / value / length and the
 * allocation (freed here) with an independent reference model.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mcg.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mcg_tmp_slot[MCG_TMP_SZ], MCG_PAD);
    op(&mcg_mac_slot[MCG_MAC_SZ], MCG_PAD);
    op(&mcg_pdata_buf[sizeof(raw_data_t)], MCG_PAD);
    op(&mcg_udata_buf[sizeof(bus_user_data_t)], MCG_PAD);
}

static int check(const mcg_case_t *tc, int ret)
{
    raw_data_t *p = (raw_data_t *)mcg_pdata_buf;
    int ok = 1, eret;
    char exp[MCG_TMP_SZ * 2] = "";
    enum { K_NONE, K_COUNT, K_STR, K_BOOL } kind = K_NONE;
    int qn = 0; for (int i = 0; i < MCG_MAXS; i++) if (tc->s[i].present) qn++;
    int enabled = 0;

    if (tc->name == NULL) eret = bus_error_invalid_input;
    else if (tc->queue_null) eret = bus_error_general;
    else if (strcmp(tc->name, "Device.WiFi.X_RDK_CSINumberOfEntries") == 0) { eret = bus_error_success; kind = K_COUNT; }
    else {
        const char *pre = "Device.WiFi.X_RDK_CSI.";
        eret = bus_error_invalid_input;
        if (strncmp(tc->name, pre, strlen(pre)) == 0) {
            const char *q = tc->name + strlen(pre);
            int neg = 0, nd = 0; long idx = 0;
            if (*q == '-') { neg = 1; q++; }
            while (*q >= '0' && *q <= '9' && nd < 4) { idx = idx * 10 + (*q - '0'); q++; nd++; }
            if (nd > 0 && *q == '.' && q[1] != '\0') {
                const char *param = q + 1;
                int found = -1;
                if (!neg) for (int i = 0; i < MCG_MAXS; i++) if (tc->s[i].present && tc->null_entry != i && (long)tc->s[i].num == idx) { found = i; break; }
                if (found < 0) eret = bus_error_general;
                else if (strcmp(param, "ClientMaclist") == 0) {
                    if (tc->malloc_fail) eret = bus_error_out_of_resources;
                    else {
                        eret = bus_error_success; kind = K_STR;
                        for (int j = 0; j < tc->s[found].nclients; j++) {
                            char m[16]; snprintf(m, sizeof(m), "%02x%02x%02x%02x%02x%02x", 0xA0 | j, tc->s[found].base, 0x0B, 0xCD, 0xEF, 0x10 + j);
                            if (j) strcat(exp, ","); strcat(exp, m);
                        }
                    }
                } else if (strcmp(param, "Enable") == 0) { eret = bus_error_success; kind = K_BOOL; enabled = tc->s[found].enabled; }
            }
        }
    }
    if (ret != eret) { printf("    status %d, expected %d\n", ret, eret); ok = 0; }
    if (kind == K_COUNT) {
        if (p->data_type != bus_data_type_uint32 || p->raw_data.u32 != (uint32_t)qn) { printf("    count %u type %x, expected %d\n", p->raw_data.u32, p->data_type, qn); ok = 0; }
    } else if (kind == K_BOOL) {
        if (p->data_type != bus_data_type_boolean || p->raw_data.b != (bool)enabled) { printf("    enable %d, expected %d\n", p->raw_data.b, enabled); ok = 0; }
    } else if (kind == K_STR) {
        if (p->data_type != bus_data_type_string || p->raw_data.bytes == NULL || strcmp((char *)p->raw_data.bytes, exp) != 0 || p->raw_data_len != strlen(exp) + 1) {
            printf("    string \"%s\" len %u, expected \"%s\"\n", p->raw_data.bytes ? (char *)p->raw_data.bytes : "(null)", p->raw_data_len, exp); ok = 0;
        }
    }
    if (kind == K_STR && p->raw_data.bytes) free(p->raw_data.bytes);
    return ok;
}

int test_csi_get_handler(const mcg_case_t *tc)
{
    char *name = tc->name ? strdup(tc->name) : NULL;
    poison(1);
    int ret = mcg_call(name, (raw_data_t *)mcg_pdata_buf, (bus_user_data_t *)mcg_udata_buf);
    poison(0);
    free(name);
    return check(tc, ret);
}

extern "C" void run_all_tests_csi_get_handler(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mcg_suite[i].test_name != NULL; i++) {
        mcg_case_t *test = &mcg_suite[i];
        printf("--- Running Test: %s ---\n", test->test_name);
        construct_csi_get_handler_input(test);
        int ok = test_csi_get_handler(test);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\ncsi_get_handler: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
