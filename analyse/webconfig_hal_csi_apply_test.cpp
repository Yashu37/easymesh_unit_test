/*
 * TEST RUNNER: webconfig_hal_csi_apply_test
 *
 * Poisoned around the call: the decoded data stand-in past its size.  The session blocks (exactly sizeof(csi_data_t)) and tmp_cli_list (malloc 96) are heap blocks with ASan redzones;
 * unique_mac_list[5] is an internal stack array.  check() replays the intended behaviour in an independent model (limit check, delete ALL stale sessions, create / update, recorded calls,
 * final current queue) and compares.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mwa.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mwa_data_buf[sizeof(webconfig_subdoc_decoded_data_t)], MWA_PAD);
}

typedef struct { int isnull; csi_data_t d; } siment_t;

static int check(const mwa_case_t *tc, int ret, const csi_data_t curv[], const int curnull[], int ncur, const csi_data_t newv[], const int newnull[], int nnew)
{
    int ok = 1, mfail_stop = 0;
    char ecalls[64][160]; int ne = 0;
    siment_t sim[16]; int ns = 0;
    for (int i = 0; i < ncur; i++) { sim[ns].isnull = curnull[i]; if (!curnull[i]) sim[ns].d = curv[i]; ns++; }
    if (tc->cur_null) { if (ret != -1) { printf("    status %d, expected -1 (no current queue)\n", ret); ok = 0; } return ok; }
    if (tc->mfail == 1) { if (ret != -1) { printf("    status %d, expected -1 (malloc failed)\n", ret); ok = 0; } if (mwa_ncalls) { printf("    calls after a failed malloc\n"); ok = 0; } return ok; }
    if (tc->data_null) { if (ret != -1) { printf("    status %d, expected -1 for a NULL data pointer\n", ret); ok = 0; } return ok; }
    for (int i = 0; i < nnew; i++) if (!newnull[i] && newv[i].csi_client_count > CSI_CLIENT_PER_SESSION) {     /* more clients than csi_client_list holds: rejected, nothing changes */
        if (ret != -1) { printf("    status %d, expected -1 for client count %u\n", ret, newv[i].csi_client_count); ok = 0; }
        if (mwa_ncalls) { printf("    %d calls for a rejected configuration\n", mwa_ncalls); ok = 0; }
        if (mwa_cur_queue.n != ns) { printf("    current queue changed\n"); ok = 0; }
        return ok;
    }
    /* limit check over the enabled new sessions */
    unsigned char uniq[64][6]; int nu = 0, exceeded = 0;
    for (int i = 0; i < nnew && !exceeded; i++) {
        if (newnull[i] || !newv[i].enabled) continue;
        for (unsigned j = 0; j < newv[i].csi_client_count && !exceeded; j++) {
            int f = 0; for (int k = 0; k < nu; k++) if (!memcmp(uniq[k], newv[i].csi_client_list[j], 6)) { f = 1; break; }
            if (!f) { if (nu + 1 > MAX_NUM_CSI_CLIENTS) exceeded = 1; else memcpy(uniq[nu++], newv[i].csi_client_list[j], 6); }
        }
    }
    if (!exceeded) {
        for (int i = 0; i < ns; i++) {                       /* delete EVERY stale current session */
            if (sim[i].isnull) continue;
            int f = 0; for (int k = 0; k < nnew; k++) if (!newnull[k] && newv[k].csi_session_num == sim[i].d.csi_session_num) f = 1;
            if (!f) { snprintf(ecalls[ne++], 160, "D%d", (int)sim[i].d.csi_session_num); for (int k = i; k < ns - 1; k++) sim[k] = sim[k + 1]; ns--; i--; }
        }
        for (int i = 0; i < nnew; i++) {
            if (newnull[i]) continue;
            char lst[160] = ""; for (unsigned j = 0; j < newv[i].csi_client_count; j++) { char m[24]; snprintf(m, sizeof(m), "%02x:%02x:%02x:%02x:%02x:%02x", newv[i].csi_client_list[j][0], newv[i].csi_client_list[j][1], newv[i].csi_client_list[j][2], newv[i].csi_client_list[j][3], newv[i].csi_client_list[j][4], newv[i].csi_client_list[j][5]); if (j) strcat(lst, ","); strcat(lst, m); }
            int fi = -1; for (int k = 0; k < ns; k++) if (!sim[k].isnull && sim[k].d.csi_session_num == newv[i].csi_session_num) { fi = k; break; }
            int num = (int)newv[i].csi_session_num;
            if (fi < 0) {
                snprintf(ecalls[ne++], 160, "C%d", num);
                if (tc->mfail == 2) { snprintf(ecalls[ne++], 160, "D%d", num); mfail_stop = 1; break; }      /* copy failed: the created session is deleted again */
                for (int k = ns; k > 0; k--) sim[k] = sim[k - 1]; sim[0].isnull = 0; sim[0].d = newv[i]; ns++;
                snprintf(ecalls[ne++], 160, "E%d:%d", num, newv[i].enabled); snprintf(ecalls[ne++], 160, "M%d:%s", num, lst);
            } else if (memcmp(&sim[fi].d, &newv[i], sizeof(csi_data_t)) != 0) {
                snprintf(ecalls[ne++], 160, "E%d:%d", num, newv[i].enabled); snprintf(ecalls[ne++], 160, "M%d:%s", num, lst);
                sim[fi].d = newv[i];
            }
        }
    }
    if (mfail_stop && ret != -1) { printf("    status %d, expected -1 (malloc of the session copy failed)\n", ret); ok = 0; }
    if (mwa_ncalls != ne) { printf("    %d recorded calls, expected %d\n", mwa_ncalls, ne); ok = 0; }
    else for (int k = 0; k < ne; k++) if (strcmp(mwa_calls[k], ecalls[k]) != 0) { printf("    call #%d '%s', expected '%s'\n", k, mwa_calls[k], ecalls[k]); ok = 0; }
    /* final current queue */
    if (mwa_cur_queue.n != ns) { printf("    current queue holds %d entries, expected %d\n", mwa_cur_queue.n, ns); ok = 0; }
    else for (int k = 0; k < ns; k++) {
        csi_data_t *g = (csi_data_t *)mwa_cur_queue.items[k];
        if ((g == NULL) != (sim[k].isnull != 0)) { printf("    queue entry %d NULL-ness differs\n", k); ok = 0; }
        else if (g && memcmp(g, &sim[k].d, sizeof(csi_data_t)) != 0) { printf("    queue entry %d (session %lu) differs from the expected state\n", k, g->csi_session_num); ok = 0; }
    }
    for (int i = 0; i < nnew; i++) if (!newnull[i] && memcmp(mwa_new_queue.items[i], &newv[i], sizeof(csi_data_t)) != 0) { printf("    new config entry %d was modified\n", i); ok = 0; }
    return ok;
}

extern "C" void run_all_tests_webconfig_hal_csi_apply(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mwa_suite[i].test_name != NULL; i++) {
        mwa_case_t *tc = &mwa_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_webconfig_hal_csi_apply_input(tc);
        csi_data_t curv[16], newv[16]; int curnull[16], newnull[16]; int ncur = mwa_cur_queue.n, nnew = mwa_new_queue.n;
        for (int k = 0; k < ncur; k++) { curnull[k] = mwa_cur_queue.items[k] == NULL; if (!curnull[k]) memcpy(&curv[k], mwa_cur_queue.items[k], sizeof(csi_data_t)); }
        for (int k = 0; k < nnew; k++) { newnull[k] = mwa_new_queue.items[k] == NULL; if (!newnull[k]) memcpy(&newv[k], mwa_new_queue.items[k], sizeof(csi_data_t)); }
        poison(1);
        int ret = mwa_call(tc->data_null ? NULL : (webconfig_subdoc_decoded_data_t *)mwa_data_buf);
        poison(0);
        int ok = check(tc, ret, curv, curnull, ncur, newv, newnull, nnew);
        for (int k = 0; k < mwa_cur_queue.n; k++) free(mwa_cur_queue.items[k]);
        for (int k = 0; k < mwa_new_queue.n; k++) free(mwa_new_queue.items[k]);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\nwebconfig_hal_csi_apply: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
