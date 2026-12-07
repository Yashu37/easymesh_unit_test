/*
 * TEST CASES / CONSTRUCTOR: construct_csi_get_session
 *
 * Stand-ins: an array queue (index 0 = head = most recently pushed), a ctrl and a motion app (poisonable buffers); queued sessions are malloc'ed with their
 * number set.  mkfifo and malloc are recorders: mkfifo can succeed, fail with EEXIST (accepted) or fail with EACCES (rejected); malloc and queue_push can fail.
 * Inputs crossed: create FALSE / TRUE, session already queued as first / middle / last entry or absent, empty queue, NULL queue entries, ctrl / app / queue
 * pointer missing (get_csi_session_queue() NULL), malloc failing, mkfifo ok / EEXIST / EACCES, queue_push failing, session numbers 0, -1, INT_MAX, INT_MIN
 * (the fifo path must stay inside fifo_path[64]).  The rej_* cases (create with no session queue) crashed the original (queue_push dereferenced the NULL queue).
 * Expected (CORRECT behaviour): an existing session is returned untouched with no side effects; create FALSE returns NULL; creating allocates one zeroed
 * session (interval MIN_CSI_INTERVAL, number set, disabled, unsubscribed, fd -1), makes "/tmp/csi_motion_pipe<n>" with mode 0777 (EEXIST accepted), pushes it
 * on the queue and returns it; every failure (malloc, mkfifo other than EEXIST, push, no queue) returns NULL without leaking the session or crashing; with no queue nothing is allocated and no fifo is made.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "mcs.h"

char   mcs_slot[MCS_SLOT_SZ + MCS_PAD];
alignas(16) char mcs_ctrl_buf[sizeof(wifi_ctrl_t) + MCS_PAD];
alignas(16) char mcs_app_buf[sizeof(wifi_app_t) + MCS_PAD];
queue_t mcs_queue;
csi_session_t *mcs_pre[MCS_MAXS];
int  mcs_queue_null, mcs_malloc_fail, mcs_mkfifo_mode, mcs_push_fail;
int  mcs_mallocs, mcs_frees, mcs_mkfifos, mcs_mkfifo_mode_arg, mcs_pushes, mcs_unlinks;
char mcs_unlink_path[MCS_SLOT_SZ];
char mcs_mkfifo_path[MCS_SLOT_SZ];
void *mcs_last_malloc;

#define U UNUSED
/* name, create, num, q[3] (head first), queue_null, malloc_fail, mkfifo_mode, push_fail */
mcs_case_t mcs_suite[] = {
    { "found_first_no_create",      0, 5, {5, 6, U},  0, 0, 0, 0 },
    { "found_middle_no_create",     0, 6, {5, 6, 7},  0, 0, 0, 0 },
    { "found_last_no_create",       0, 7, {5, 6, 7},  0, 0, 0, 0 },
    { "found_with_create",          1, 6, {5, 6, U},  0, 0, 0, 0 },
    { "found_create_malloc_fails",  1, 6, {5, 6, U},  0, 1, 0, 0 },
    { "found_after_null_entry",     1, 6, {NULLE, 6, U}, 0, 0, 0, 0 },
    { "absent_no_create",           0, 9, {5, 6, U},  0, 0, 0, 0 },
    { "empty_no_create",            0, 9, {U, U, U},  0, 0, 0, 0 },
    { "null_entries_no_create",     0, 9, {NULLE, NULLE, U}, 0, 0, 0, 0 },
    { "create_empty",               1, 3, {U, U, U},  0, 0, 0, 0 },
    { "create_with_two_queued",     1, 9, {5, 6, U},  0, 0, 0, 0 },
    { "create_with_three_queued",   1, 9, {5, 6, 7},  0, 0, 0, 0 },
    { "create_after_null_entry",    1, 9, {NULLE, 6, U}, 0, 0, 0, 0 },
    { "create_mkfifo_exists",       1, 3, {U, U, U},  0, 0, 1, 0 },
    { "create_mkfifo_fails",        1, 3, {5, U, U},  0, 0, 2, 0 },
    { "create_malloc_fails",        1, 3, {5, U, U},  0, 1, 0, 0 },
    { "create_push_fails",          1, 3, {5, U, U},  0, 0, 0, 1 },
    { "create_push_fails_fifo_exists", 1, 3, {5, U, U}, 0, 0, 1, 1 },
    { "create_number_zero",         1, 0, {U, U, U},  0, 0, 0, 0 },
    { "create_number_minus_1",      1, -1, {U, U, U}, 0, 0, 0, 0 },
    { "create_number_int_max",      1, INT_MAX, {U, U, U}, 0, 0, 0, 0 },
    { "create_number_int_min",      1, INT_MIN, {U, U, U}, 0, 0, 0, 0 },
    { "found_number_int_min",       1, INT_MIN, {INT_MIN, U, U}, 0, 0, 0, 0 },
    { "ctrl_null_no_create",        0, 5, {5, U, U},  1, 0, 0, 0 },
    { "app_null_no_create",         0, 5, {5, U, U},  2, 0, 0, 0 },
    { "queue_ptr_null_no_create",   0, 5, {5, U, U},  3, 0, 0, 0 },
    { "queue_ptr_null_create_malloc_fails", 1, 5, {U, U, U}, 3, 1, 0, 0 },
    /* inputs that crashed the original (queue_push dereferenced the NULL queue) */
    { "rej_ctrl_null_create",       1, 5, {U, U, U},  1, 0, 0, 0 },
    { "rej_app_null_create",        1, 5, {U, U, U},  2, 0, 0, 0 },
    { "rej_queue_ptr_null_create",  1, 5, {U, U, U},  3, 0, 0, 0 },
    { NULL, 0, 0, {0, 0, 0}, 0, 0, 0, 0 }
};

void construct_csi_get_session_input(const mcs_case_t *tc)
{
    for (int i = 0; i < mcs_queue.n; i++) free(mcs_queue.items[i]);     /* sessions the previous case left behind */
    memset(&mcs_queue, 0, sizeof(mcs_queue));
    memset(mcs_ctrl_buf, 0, sizeof(mcs_ctrl_buf));
    memset(mcs_app_buf, 0, sizeof(mcs_app_buf));
    wifi_app_t *app = (wifi_app_t *)mcs_app_buf;
    app->data.u.motion.csi_session_queue = (tc->queue_null == 3) ? NULL : &mcs_queue;
    mcs_queue_null = tc->queue_null; mcs_malloc_fail = tc->malloc_fail; mcs_mkfifo_mode = tc->mkfifo_mode; mcs_push_fail = tc->push_fail;
    for (int i = 0; i < MCS_MAXS; i++) {
        mcs_pre[i] = NULL;
        if (tc->q[i] == UNUSED) continue;
        if (tc->q[i] == NULLE) { mcs_queue.items[mcs_queue.n++] = NULL; continue; }
        csi_session_t *c = (csi_session_t *)calloc(1, sizeof(csi_session_t));
        c->csi_sess_number = tc->q[i]; c->csi_time_interval = 777; c->csi_fd = 42;
        mcs_pre[i] = c;
        mcs_queue.items[mcs_queue.n++] = c;
    }
    mcs_mallocs = mcs_frees = mcs_mkfifos = mcs_pushes = mcs_unlinks = 0; memset(mcs_unlink_path, 0, sizeof(mcs_unlink_path)); mcs_mkfifo_mode_arg = -1; mcs_last_malloc = NULL;
    memset(mcs_mkfifo_path, 0, sizeof(mcs_mkfifo_path));
}
