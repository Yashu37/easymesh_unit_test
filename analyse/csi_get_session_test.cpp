/*
 * TEST RUNNER: csi_get_session_test
 *
 * Poisoned around the call: the fifo_path slot past 64 (the handler writes fifo_path through the redirected snprintf into it) and the ctrl / motion app
 * stand-ins past their sizes.  fifo_path[64] itself is internal (auto-guarded by ASan); the sessions are heap blocks (redzones).  check() compares the returned
 * session, the queue, the allocations (leaks), the mkfifo call and the initial field values with an independent reference model.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mcs.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mcs_slot[MCS_SLOT_SZ], MCS_PAD);
    op(&mcs_ctrl_buf[sizeof(wifi_ctrl_t)], MCS_PAD);
    op(&mcs_app_buf[sizeof(wifi_app_t)], MCS_PAD);
}

static int check(const mcs_case_t *tc, csi_session_t *r, int qn_before)
{
    int ok = 1;
    int have_queue = (tc->queue_null == 0);
    int found = -1;
    if (have_queue) for (int i = 0; i < qn_before; i++) if (mcs_pre[i] && mcs_pre[i]->csi_sess_number == tc->num) { found = i; break; }
    if (found >= 0) {
        if (r != mcs_pre[found]) { printf("    returned %p, expected the queued session %p\n", (void *)r, (void *)mcs_pre[found]); ok = 0; }
        if (mcs_mallocs || mcs_frees || mcs_mkfifos || mcs_pushes) { printf("    side effects: malloc %d free %d mkfifo %d push %d\n", mcs_mallocs, mcs_frees, mcs_mkfifos, mcs_pushes); ok = 0; }
        if (mcs_queue.n != qn_before) { printf("    queue count changed to %d\n", mcs_queue.n); ok = 0; }
        return ok;
    }
    if (!tc->create) {
        if (r != NULL) { printf("    returned %p, expected NULL\n", (void *)r); ok = 0; }
        if (mcs_mallocs || mcs_frees || mcs_mkfifos || mcs_pushes) { printf("    side effects: malloc %d free %d mkfifo %d push %d\n", mcs_mallocs, mcs_frees, mcs_mkfifos, mcs_pushes); ok = 0; }
        return ok;
    }
    if (!have_queue) {
        if (r != NULL || mcs_mallocs || mcs_mkfifos || mcs_pushes) { printf("    no queue: returned %p, malloc %d mkfifo %d push %d, expected NULL and nothing allocated\n", (void *)r, mcs_mallocs, mcs_mkfifos, mcs_pushes); ok = 0; }
        return ok;
    }
    if (tc->malloc_fail) {
        if (r != NULL || mcs_mkfifos) { printf("    malloc failure: returned %p, mkfifo calls %d\n", (void *)r, mcs_mkfifos); ok = 0; }
        return ok;
    }
    char epath[MCS_SLOT_SZ]; snprintf(epath, sizeof(epath), "/tmp/csi_motion_pipe%d", tc->num);
    if (mcs_mkfifos != 1 || mcs_mkfifo_mode_arg != 0777 || strcmp(mcs_mkfifo_path, epath) != 0) {
        printf("    mkfifo %d times, mode %o, path \"%s\", expected once, 0777, \"%s\"\n", mcs_mkfifos, mcs_mkfifo_mode_arg, mcs_mkfifo_path, epath); ok = 0;
    }
    if (tc->mkfifo_mode == 2) {
        if (r != NULL || mcs_frees != 1 || mcs_queue.n != qn_before) { printf("    mkfifo failure: returned %p, frees %d, queue %d\n", (void *)r, mcs_frees, mcs_queue.n); ok = 0; }
        return ok;
    }
    if (tc->push_fail) {
        if (r != NULL || mcs_frees != 1 || mcs_queue.n != qn_before) { printf("    push failure: returned %p, frees %d (leaked session), queue %d\n", (void *)r, mcs_frees, mcs_queue.n); ok = 0; }
        /* a fifo made by this call is removed again; one that already existed (EEXIST) is left alone */
        if (tc->mkfifo_mode == 0) {
            if (mcs_unlinks != 1 || strcmp(mcs_unlink_path, epath) != 0) { printf("    push failure: unlink %d times, path \"%s\", expected once, \"%s\" (the new fifo leaks in /tmp)\n", mcs_unlinks, mcs_unlink_path, epath); ok = 0; }
        } else if (mcs_unlinks != 0) { printf("    push failure: pre-existing fifo unlinked (%d)\n", mcs_unlinks); ok = 0; }
        return ok;
    }
    if (r == NULL) { printf("    returned NULL, expected a new session\n"); return 0; }
    if (r->csi_time_interval != MIN_CSI_INTERVAL || r->csi_sess_number != tc->num || r->enable || r->subscribed || r->csi_fd != -1 || r->no_of_mac != 0) {
        printf("    new session fields wrong (interval %d number %d enable %d sub %d fd %d)\n", r->csi_time_interval, r->csi_sess_number, r->enable, r->subscribed, r->csi_fd); ok = 0;
    }
    for (int j = 0; j < MAX_CSI_CLIENTS_PER_SESSION; j++)
        if (r->mac_is_connected[j] || r->ap_index[j] != 0) { printf("    new session not zeroed at %d\n", j); ok = 0; break; }
    if (mcs_queue.n != qn_before + 1 || mcs_queue.items[0] != r) { printf("    queue count %d / head %p, expected %d with the new session at the head\n", mcs_queue.n, mcs_queue.items[0], qn_before + 1); ok = 0; }
    if (mcs_frees != 0) { printf("    frees %d\n", mcs_frees); ok = 0; }
    return ok;
}

int test_csi_get_session(const mcs_case_t *tc)
{
    int qn = mcs_queue.n;
    poison(1);
    csi_session_t *r = mcs_call(tc->create != 0, tc->num);
    poison(0);
    return check(tc, r, qn);
}

extern "C" void run_all_tests_csi_get_session(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mcs_suite[i].test_name != NULL; i++) {
        mcs_case_t *test = &mcs_suite[i];
        printf("--- Running Test: %s ---\n", test->test_name);
        construct_csi_get_session_input(test);
        int ok = test_csi_get_session(test);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", test->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", test->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\ncsi_get_session: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
