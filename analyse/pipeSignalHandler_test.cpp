/*
 * TEST RUNNER: pipeSignalHandler_test
 *
 * Poisoned around the call: the fifo_path[64] slot tail (the snprintf redirect target).  Session objects are heap blocks (redzones).  check() compares close / unlink records and the sessions'
 * descriptors with an independent model.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "mps.h"

static void poison(int on)
{
    void (*op)(void const volatile *, size_t) = on ? __asan_poison_memory_region : __asan_unpoison_memory_region;
    op(&mps_slot[MPS_SLOT_SZ], MPS_PAD);
}

static int check(const mps_case_t *tc, const int fd_before[MPS_MAXS])
{
    int ok = 1, nclose = 0, ci = 0;
    int efd[16], n = 0; char epath[16][64];
    if (!tc->queue_null)
        for (int i = 0; i < MPS_MAXS; i++) {
            if (!tc->s[i].present || i == tc->null_entry) continue;
            if (fd_before[i] >= 0) { efd[n] = fd_before[i]; snprintf(epath[n], 64, "/tmp/csi_motion_pipe%d", tc->s[i].num); n++; }
        }
    nclose = n;
    if (mps_nclose != nclose) { printf("    %d close() calls, expected %d\n", mps_nclose, nclose); ok = 0; }
    if (mps_nunlink != nclose) { printf("    %d unlink() calls, expected %d\n", mps_nunlink, nclose); ok = 0; }
    if (mps_nclose == nclose && mps_nunlink == nclose)
        for (ci = 0; ci < n; ci++) {
            if (mps_close_fd[ci] != efd[ci]) { printf("    close #%d fd %d, expected %d\n", ci, mps_close_fd[ci], efd[ci]); ok = 0; }
            if (strcmp(mps_unlink_path[ci], epath[ci]) != 0) { printf("    unlink #%d '%s', expected '%s'\n", ci, mps_unlink_path[ci], epath[ci]); ok = 0; }
        }
    for (int i = 0; i < MPS_MAXS; i++) {
        if (!mps_sess[i]) continue;
        int e = (tc->queue_null || i == tc->null_entry || fd_before[i] < 0) ? fd_before[i] : -1;
        if (mps_sess[i]->csi_fd != e) { printf("    session %d csi_fd %d, expected %d\n", i, mps_sess[i]->csi_fd, e); ok = 0; }
    }
    return ok;
}

extern "C" void run_all_tests_pipeSignalHandler(void)
{
    int n = 0, pass = 0;
    for (int i = 0; mps_suite[i].test_name != NULL; i++) {
        mps_case_t *tc = &mps_suite[i];
        printf("--- Running Test: %s ---\n", tc->test_name);
        construct_pipeSignalHandler_input(tc);
        int before[MPS_MAXS]; for (int k = 0; k < MPS_MAXS; k++) before[k] = mps_sess[k] ? mps_sess[k]->csi_fd : -1;
        poison(1);
        mps_call(13);
        poison(0);
        int ok = check(tc, before);
        n++; pass += ok;
        if (ok) printf("================== %s: \033[32mPASS\033[0m ==============\n", tc->test_name);
        else    printf("===== %s: \033[31mFAIL\033[0m =====\n", tc->test_name);
        printf("------------------------------------------------------------------------------------------------------------------------------\n");
    }
    printf("\npipeSignalHandler: %d cases, %d passed, %d failed\n", n, pass, n - pass);
}
