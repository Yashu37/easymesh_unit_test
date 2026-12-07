/*
 * TEST RUNNER: csi_set_client_mac_test
 *
 * Poisoned around the call: the mac_list slot past 650 (the handler copies the list through the redirected snprintf into it), the ctrl / motion app / csi app
 * stand-ins past their sizes and the caller-owned input list (poisoned after its terminating NUL).  mac_list[650] itself and the heap csi_session_t are guarded
 * by ASan (stack redzones / heap redzones).  check() compares the whole session (macs, ap_index, connected flags, count, untouched fields, last_publish_time) and
 * the CSI start / stop calls with an independent reference model.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sanitizer/asan_interface.h>
#include "mcm.h"

static void poison(int on, size_t inlen)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mcm_slot[MCM_SLOT_SZ], MCM_PAD);
    op(&mcm_ctrl_buf[sizeof(wifi_ctrl_t)], MCM_PAD);
    op(&mcm_app_buf[sizeof(wifi_app_t)], MCM_PAD);
    op(&mcm_csiapp_buf[sizeof(wifi_app_t)], MCM_PAD);
    op(&mcm_in[inlen + 1], MCM_INBUF - (inlen + 1));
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

static int check(const mcm_case_t *tc, const csi_session_t *snap, const csi_session_t *osnap, time_t t0, time_t t1, int have_snap)
{
    int ok = 1;
    csi_session_t *r = mcm_sess[0];
    int env_ok = !tc->ctrl_null && !tc->app_null && !tc->list_null && have_snap && tc->session == 5;
    if (!have_snap) return 1;
    csi_session_t e; memcpy(&e, snap, sizeof(e));
    int est = 0, esa = 0, ests[256], estj[256];
    int ensa = 0; int ens_ap[256]; unsigned char ens_mac[256][6];
    if (env_ok) {
        /* disable the old configuration */
        if (snap->no_of_mac > 0) {
            for (int j = 0; j < snap->no_of_mac; j++) {
                int shared = 0;
                if (osnap && osnap->enable && osnap->subscribed && !tc->paused)
                    for (int k = 0; k < osnap->no_of_mac; k++) if (memcmp(snap->mac_list[j], osnap->mac_list[k], 6) == 0) { shared = 1; break; }
                if (snap->mac_is_connected[j] && !shared) {
                    if (tc->csi_app_null) break;
                    ests[est] = snap->ap_index[j]; estj[est] = j; est++;
                }
            }
            for (int i = 0; i < snap->no_of_mac; i++) { e.mac_is_connected[i] = 0; e.ap_index[i] = -1; memset(e.mac_list[i], 0, 6); }
            e.no_of_mac = 0;
        }
        /* store the tokens */
        char buf[MCM_SLOT_SZ]; snprintf(buf, sizeof(buf), "%s", tc->list_null ? "" : mcm_in);
        int c = 0; char *save = NULL;
        for (char *tok = strtok_r(buf, ",", &save); tok && c < MAX_CSI_CLIENTS_PER_SESSION; tok = strtok_r(NULL, ",", &save)) {
            unsigned char m[6] = {0};
            if (tc->gen_kind == 0) { if (!parse_mac(tok, m)) { printf("    model: unparsable token \"%s\"\n", tok); return 0; } }
            else { memcpy(m, snap->mac_list[0], 6); /* garbage token, content not modelled */ }
            if (tc->gen_kind == 0) {
                memcpy(e.mac_list[c], m, 6);
                int ap = (m[5] % 2 == 0) ? 100 + m[5] : -1;
                e.ap_index[c] = ap; e.mac_is_connected[c] = ap >= 0;
                if (ap >= 0 && snap->enable && snap->subscribed && !tc->csi_app_null) { ens_ap[ensa] = ap; memcpy(ens_mac[ensa], m, 6); ensa++; }
            }
            c++; e.no_of_mac = c;
        }
        (void)esa;
    }
    /* compare */
    if (r->no_of_mac != e.no_of_mac) { printf("    no_of_mac %d, expected %d\n", r->no_of_mac, e.no_of_mac); ok = 0; }
    if (r->enable != e.enable || r->subscribed != e.subscribed || r->csi_time_interval != e.csi_time_interval || r->csi_sess_number != e.csi_sess_number || r->csi_fd != e.csi_fd) {
        printf("    flags / interval / number / fd changed (enable %d sub %d interval %d number %d fd %d)\n", r->enable, r->subscribed, r->csi_time_interval, r->csi_sess_number, r->csi_fd); ok = 0;
    }
    if (tc->gen_kind == 0 || !env_ok) {
        for (int j = 0; j < MAX_CSI_CLIENTS_PER_SESSION; j++) {
            if (memcmp(r->mac_list[j], e.mac_list[j], 6) != 0) { printf("    mac_list[%d] wrong\n", j); ok = 0; break; }
            if (r->mac_is_connected[j] != e.mac_is_connected[j]) { printf("    mac_is_connected[%d] %d, expected %d\n", j, r->mac_is_connected[j], e.mac_is_connected[j]); ok = 0; break; }
            if (r->ap_index[j] != e.ap_index[j]) { printf("    ap_index[%d] = %d, expected %d\n", j, r->ap_index[j], e.ap_index[j]); ok = 0; break; }
        }
        if (env_ok && snap->no_of_mac > 0 && r->no_of_mac > 0) {
            /* nothing more */
        }
    }
    /* last_publish_time: set (current time) for the stored clients, untouched for the rest */
    for (int i = 0; i < MAX_CSI_CLIENTS_PER_SESSION; i++) {
        int stored = env_ok && i < e.no_of_mac && !(snap->no_of_mac > 0 && 0);
        if (stored && tc->list_null == 0 && mcm_in[0] != '\0' && e.no_of_mac > 0 && i < e.no_of_mac) {
            if (r->last_publish_time[i].tv_sec < t0 || r->last_publish_time[i].tv_sec > t1) { printf("    last_publish_time[%d] not set\n", i); ok = 0; break; }
        }
    }
    /* CSI stop / start calls */
    if (mcm_nstops != est) { printf("    stop calls %d, expected %d\n", mcm_nstops, est); ok = 0; }
    else for (int s = 0; s < est; s++) {
        if (mcm_stop_ap[s] != ests[s] || memcmp(mcm_stop_mac[s], snap->mac_list[estj[s]], 6) != 0) { printf("    stop call %d wrong (ap %d)\n", s, mcm_stop_ap[s]); ok = 0; break; }
    }
    if (tc->gen_kind == 0) {
        if (mcm_nstarts != ensa) { printf("    start calls %d, expected %d\n", mcm_nstarts, ensa); ok = 0; }
        else for (int s = 0; s < ensa; s++)
            if (mcm_start_ap[s] != ens_ap[s] || memcmp(mcm_start_mac[s], ens_mac[s], 6) != 0) { printf("    start call %d wrong (ap %d)\n", s, mcm_start_ap[s]); ok = 0; break; }
    }
    return ok;
}

int test_csi_set_client_mac(const mcm_case_t *tc)
{
    csi_session_t snap, osnap; int have = mcm_sess[0] != NULL, have_o = mcm_sess[1] != NULL;
    if (have) memcpy(&snap, mcm_sess[0], sizeof(snap));
    if (have_o) memcpy(&osnap, mcm_sess[1], sizeof(osnap));
    size_t inlen = strlen(mcm_in);
    time_t t0 = time(NULL);
    poison(1, inlen);
    mcm_call(tc->list_null ? NULL : mcm_in, tc->session);
    poison(0, inlen);
    time_t t1 = time(NULL);
    return check(tc, &snap, have_o ? &osnap : NULL, t0, t1, have);
}

extern "C" void run_all_tests_csi_set_client_mac(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mcm_suite[i].test_name != NULL; i++) {
        mcm_case_t *test = &mcm_suite[i];
        printf("--- Running Test: %s ---\n", test->test_name);
        construct_csi_set_client_mac_input(test);
        int ok = test_csi_set_client_mac(test);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\ncsi_set_client_mac: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
