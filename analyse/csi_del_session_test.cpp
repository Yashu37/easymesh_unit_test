/*
 * TEST RUNNER: csi_del_session_test
 *
 * Poisoned around the call: the fifo_path slot past 64 (the handler writes fifo_path through the redirected snprintf into it) and the ctrl / motion
 * app / csi app stand-ins past their sizes.  fifo_path[64] itself is internal (auto-guarded by ASan); the sessions are heap blocks (redzones).
 * check() compares the queue, frees, unlink, close and the csi stop calls with an independent reference model.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mcd.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mcd_slot[MCD_SLOT_SZ], MCD_PAD);
    op(&mcd_ctrl_buf[sizeof(wifi_ctrl_t)], MCD_PAD);
    op(&mcd_app_buf[sizeof(wifi_app_t)], MCD_PAD);
    op(&mcd_csiapp_buf[sizeof(wifi_app_t)], MCD_PAD);
}

static int check(const mcd_case_t *tc, int qn_before)
{
    int ok = 1, found = -1, pos = 0;
    int eq[MCD_MAXS], en = 0;                 /* expected queue: indexes into tc->s, NULL entries as -1 */
    for (int i = 0; i < MCD_MAXS; i++) if (tc->s[i].present) eq[en++] = (tc->null_entry == i) ? -1 : i;
    if (!tc->ctrl_null && !tc->app_null)
        for (pos = 0; pos < en; pos++) if (eq[pos] >= 0 && tc->s[eq[pos]].num == tc->target) { found = eq[pos]; break; }
    int exp_n = (found >= 0) ? en - 1 : en;
    if (mcd_queue.n != exp_n) { printf("    queue count %d, expected %d (before %d)\n", mcd_queue.n, exp_n, qn_before); ok = 0; }
    if (found < 0) {
        if (mcd_frees || mcd_unlinks || mcd_closes || mcd_nstops) { printf("    frees %d unlinks %d closes %d stops %d, expected none\n", mcd_frees, mcd_unlinks, mcd_closes, mcd_nstops); ok = 0; }
        return ok;
    }
    if (mcd_frees != 1 || mcd_freed_num != tc->target) { printf("    frees %d (session %d), expected 1 (session %d)\n", mcd_frees, mcd_freed_num, tc->target); ok = 0; }
    char epath[MCD_SLOT_SZ]; snprintf(epath, sizeof(epath), "/tmp/csi_motion_pipe%d", tc->target);
    if (mcd_unlinks != 1 || strcmp(mcd_unlink_path, epath) != 0) { printf("    unlink %d \"%s\", expected \"%s\"\n", mcd_unlinks, mcd_unlink_path, epath); ok = 0; }
    if (tc->s[found].fd && (mcd_closes < 1 || mcd_close_fd != mcd_open_fd[found])) { printf("    close fd %d, expected %d\n", mcd_close_fd, mcd_open_fd[found]); ok = 0; }
    /* remaining entries in order */
    int qi = 0;
    for (int p = 0; p < en; p++) {
        if (p == pos) continue;
        void *want = eq[p] < 0 ? NULL : mcd_sess[eq[p]];
        if (qi >= mcd_queue.n || mcd_queue.items[qi] != want) { printf("    queue entry %d wrong\n", qi); ok = 0; }
        qi++;
    }
    /* expected CSI stop calls */
    int es = 0, ea[64], ej[64];
    const mcd_sess_t *d = &tc->s[found];
    for (int j = 0; j < d->nmac; j++) {
        int conn = d->conn == 1 || (d->conn == 2 && j % 2 == 0);
        int shared = 0;
        for (int p = 0; p < en && !shared; p++) {
            if (p == pos || eq[p] < 0) continue;
            const mcd_sess_t *o = &tc->s[eq[p]];
            if (!(o->enable && o->sub && !tc->paused)) continue;
            for (int k = 0; k < o->nmac; k++) if (o->base == d->base && k == j) { shared = 1; break; }
        }
        if (!shared && conn) {
            if (tc->csi_app_null) break;       /* nothing can be stopped without the csi app */
            ea[es] = 100 + j; ej[es] = j; es++;
        }
    }
    if (mcd_nstops != es) { printf("    csi stop calls %d, expected %d\n", mcd_nstops, es); ok = 0; }
    else for (int s = 0; s < es; s++) {
        unsigned char m[6] = { 0xAA, (unsigned char)d->base, 0, 0, 0, (unsigned char)ej[s] };
        if (mcd_stop_ap[s] != ea[s] || memcmp(mcd_stop_mac[s], m, 6) != 0 || mcd_stop_inst[s] != 7) { printf("    stop call %d wrong (ap %d)\n", s, mcd_stop_ap[s]); ok = 0; }
    }
    return ok;
}

int test_csi_del_session(const mcd_case_t *tc)
{
    int qn = mcd_queue.n;
    poison(1);
    mcd_call(tc->target);
    poison(0);
    return check(tc, qn);
}

extern "C" void run_all_tests_csi_del_session(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mcd_suite[i].test_name != NULL; i++) {
        mcd_case_t *test = &mcd_suite[i];
        printf("--- Running Test: %s ---\n", test->test_name);
        construct_csi_del_session_input(test);
        int ok = test_csi_del_session(test);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\ncsi_del_session: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
