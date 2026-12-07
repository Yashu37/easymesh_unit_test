/*
 * TEST RUNNER: csi_set_handler_test
 *
 * Poisoned around the call: the caller-owned event name and ClientMaclist string buffers (past their NULs) and the raw_data_t / user data stand-ins (past their sizes).
 * parameter[200], unique_mac_list[5], csi_client_list[5] and l_client_list[5] are internal arrays (auto-guarded by ASan stack redzones); the local queue entries and the
 * strdup copy are heap blocks (redzones).  check() compares the status, the pushed copy of the session list, the untouched motion queue and the create / destroy balance with
 * an independent reference model of the intended behaviour.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mcx.h"

static void poison(int on, size_t nlen, size_t slen)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mcx_name[nlen + 1], MCX_NBUF - (nlen + 1));
    op(&mcx_str[slen + 1], MCX_NBUF - (slen + 1));
    op(&mcx_pdata_buf[sizeof(raw_data_t)], MCX_PAD);
    op(&mcx_udata_buf[sizeof(bus_user_data_t)], MCX_PAD);
}

static int parse_mac(const char *tok, unsigned char out[6])
{
    char h[32]; int n = 0;
    for (const char *p = tok; *p && n < 31; p++) if (*p != ':') h[n++] = *p;
    h[n] = 0;
    if (n != 12) return 0;
    for (int i = 0; i < 6; i++) { unsigned v; if (sscanf(h + 2 * i, "%2x", &v) != 1) return 0; out[i] = v; }
    return 1;
}

/* distinct macs of the given lists must not exceed 5 */
static int distinct(unsigned char macs[][6], int n)
{
    int d = 0;
    for (int i = 0; i < n; i++) { int dup = 0; for (int k = 0; k < i; k++) if (!memcmp(macs[i], macs[k], 6)) { dup = 1; break; } if (!dup) d++; }
    return d;
}

static int check(const mcx_case_t *tc, int ret, const csi_data_t cur[MCX_MAXS], const int have[MCX_MAXS])
{
    int ok = 1, eret = bus_error_success, eapply = 0;
    csi_data_t exp[MCX_MAXS]; memcpy(exp, cur, sizeof(exp));
    int ns = 0; for (int i = 0; i < MCX_MAXS; i++) if (have[i]) ns++;
    if (tc->name == NULL) eret = bus_error_invalid_input;
    else if (tc->mq_null) eret = bus_error_general;
    else {
        const char *pre = "Device.WiFi.X_RDK_CSI.";
        eret = bus_error_invalid_input;
        if (strncmp(tc->name, pre, strlen(pre)) == 0) {
            const char *q = tc->name + strlen(pre); int nd = 0; long idx = 0;
            while (*q >= '0' && *q <= '9' && nd < 4) { idx = idx * 10 + (*q - '0'); q++; nd++; }
            if (nd > 0 && *q == '.' && q[1] != '\0') {
                const char *param = q + 1; int t = -1;
                for (int i = 0; i < MCX_MAXS; i++) if (have[i] && (long)cur[i].csi_session_num == idx) { t = i; break; }
                if (t < 0) eret = bus_error_general;
                else if (strcmp(param, "ClientMaclist") == 0) {
                    if (tc->ptype != 0 || tc->pstr == NULL) eret = bus_error_invalid_input;
                    else {
                        unsigned char nl[8][6]; int nt = 0; char buf[MCX_NBUF]; snprintf(buf, sizeof(buf), "%s", tc->pstr); char *sv = NULL; int bad = 0;
                        for (char *tok = strtok_r(buf, ",", &sv); tok; tok = strtok_r(NULL, ",", &sv)) {
                            if (nt < 8) { if (!parse_mac(tok, nl[nt])) bad = 1; }
                            nt++;
                        }
                        if (bad) { printf("    model: unparsable token\n"); return 0; }
                        if (nt > MAX_NUM_CSI_CLIENTS) eret = bus_error_general;
                        else {
                            unsigned char padded[5][6]; memset(padded, 0, sizeof(padded)); for (int i = 0; i < nt; i++) memcpy(padded[i], nl[i], 6);
                            if (memcmp(cur[t].csi_client_list, padded, sizeof(padded)) != 0) {
                                unsigned char all[64][6]; int na = 0;
                                for (int i = 0; i < MCX_MAXS; i++) {
                                    if (!have[i] || !cur[i].enabled) continue;
                                    if (i == t) { for (int k = 0; k < nt; k++) memcpy(all[na++], nl[k], 6); }
                                    else for (unsigned k = 0; k < cur[i].csi_client_count; k++) memcpy(all[na++], cur[i].csi_client_list[k], 6);
                                }
                                if (distinct(all, na) > MAX_NUM_CSI_CLIENTS) eret = bus_error_general;
                                else { memcpy(exp[t].csi_client_list, padded, sizeof(padded)); exp[t].csi_client_count = nt; eapply = 1; eret = bus_error_success; }
                            } else eret = bus_error_success;
                        }
                    }
                } else if (strcmp(param, "Enable") == 0) {
                    if (tc->ptype != 1) eret = bus_error_invalid_input;
                    else {
                        eret = bus_error_success;
                        if ((bool)tc->pbool != cur[t].enabled) {
                            if (tc->pbool) {
                                unsigned char all[64][6]; int na = 0;
                                for (int i = 0; i < MCX_MAXS; i++) {
                                    if (!have[i]) continue;
                                    if (i != t && !cur[i].enabled) continue;
                                    for (unsigned k = 0; k < cur[i].csi_client_count; k++) memcpy(all[na++], cur[i].csi_client_list[k], 6);
                                }
                                if (distinct(all, na) > MAX_NUM_CSI_CLIENTS) eret = bus_error_general;
                                else { exp[t].enabled = true; eapply = 1; }
                            } else { exp[t].enabled = false; eapply = 1; }
                        }
                    }
                } else eret = bus_error_success;      /* unknown parameter: not modelled, nothing applied */
            }
        }
    }
    if (ret != eret) { printf("    status %d, expected %d\n", ret, eret); ok = 0; }
    if (mcx_pushes != eapply) { printf("    pushes %d, expected %d\n", mcx_pushes, eapply); ok = 0; }
    if (eapply && mcx_pushes == 1) {
        if (mcx_push_n != ns) { printf("    pushed %d sessions, expected %d\n", mcx_push_n, ns); ok = 0; }
        for (int i = 0; i < MCX_MAXS; i++) {
            if (!have[i]) continue;
            const csi_data_t *g = NULL; for (int k = 0; k < mcx_push_n; k++) if (mcx_push_snap[k].csi_session_num == exp[i].csi_session_num) g = &mcx_push_snap[k];
            if (!g) { printf("    session %lu missing from the push\n", exp[i].csi_session_num); ok = 0; continue; }
            if (g->enabled != exp[i].enabled || g->csi_client_count != exp[i].csi_client_count || memcmp(g->csi_client_list, exp[i].csi_client_list, sizeof(exp[i].csi_client_list)) != 0) {
                printf("    pushed session %lu: enabled %d count %u, expected enabled %d count %u (or the list differs)\n", g->csi_session_num, g->enabled, g->csi_client_count, exp[i].enabled, exp[i].csi_client_count); ok = 0;
            }
        }
    }
    for (int i = 0; i < MCX_MAXS; i++)
        if (have[i] && memcmp(mcx_motion[i], &cur[i], sizeof(csi_data_t)) != 0) { printf("    the motion queue entry %d was modified\n", i); ok = 0; }
    if (mcx_creates != mcx_destroys) { printf("    local queue created %d, destroyed %d\n", mcx_creates, mcx_destroys); ok = 0; }
    return ok;
}

int test_csi_set_handler(const mcx_case_t *tc)
{
    csi_data_t cur[MCX_MAXS]; int have[MCX_MAXS];
    memset(cur, 0, sizeof(cur));
    for (int i = 0; i < MCX_MAXS; i++) { have[i] = mcx_motion[i] != NULL; if (have[i]) memcpy(&cur[i], mcx_motion[i], sizeof(csi_data_t)); }
    size_t nlen = strlen(mcx_name), slen = strlen(mcx_str);
    poison(1, nlen, slen);
    int ret = mcx_call(tc->name ? mcx_name : NULL, (raw_data_t *)mcx_pdata_buf, (bus_user_data_t *)mcx_udata_buf);
    poison(0, nlen, slen);
    return check(tc, ret, cur, have);
}

extern "C" void run_all_tests_csi_set_handler(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mcx_suite[i].test_name != NULL; i++) {
        mcx_case_t *test = &mcx_suite[i];
        printf("--- Running Test: %s ---\n", test->test_name);
        construct_csi_set_handler_input(test);
        int ok = test_csi_set_handler(test);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\ncsi_set_handler: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
