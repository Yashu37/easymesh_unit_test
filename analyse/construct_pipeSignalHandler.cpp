/*
 * TEST CASES / CONSTRUCTOR: construct_pipeSignalHandler
 *
 * Inputs crossed: session queue missing / empty / with one to four sessions, descriptors > 0 / -1 / 0, a NULL queue entry, sessions with the same number, session numbers 0 / large / negative /
 * INT_MIN (longest path).
 * Expected (CORRECT behaviour, independent model in the runner): every session holding a valid descriptor gets exactly one close(fd), its csi_fd set to -1 and its FIFO "/tmp/csi_motion_pipe<N>"
 * unlinked once; sessions without a descriptor are left alone; a NULL queue or NULL entries are skipped; nothing is written outside fifo_path[64].
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include "mps.h"

char mps_slot[MPS_SLOT_SZ + MPS_PAD];
queue_t mps_queue;
csi_session_t *mps_sess[MPS_MAXS];
int  mps_nclose, mps_close_fd[16], mps_nunlink; char mps_unlink_path[16][64]; int mps_queue_null;

#define NO {0,0,0}
mps_case_t mps_suite[] = {
    { "queue_null",                 {{1,1,5}, NO, NO, NO}, -1, 1 },
    { "queue_empty",                {NO, NO, NO, NO}, -1, 0 },
    { "one_session_fd_open",        {{1,1,5}, NO, NO, NO}, -1, 0 },
    { "one_session_fd_closed",      {{1,1,-1}, NO, NO, NO}, -1, 0 },
    { "two_sessions_both_open",     {{1,1,5},{1,2,6}, NO, NO}, -1, 0 },
    { "two_sessions_one_open",      {{1,1,-1},{1,2,6}, NO, NO}, -1, 0 },
    { "four_sessions_mixed",        {{1,1,5},{1,2,-1},{1,3,7},{1,4,-1}}, -1, 0 },
    { "four_sessions_all_open",     {{1,1,5},{1,2,6},{1,3,7},{1,4,8}}, -1, 0 },
    { "fd_one",                     {{1,1,1}, NO, NO, NO}, -1, 0 },
    { "null_entry_first",           {{1,1,5},{1,2,6}, NO, NO}, 0, 0 },
    { "null_entry_middle",          {{1,1,5},{1,2,6},{1,3,7}, NO}, 1, 0 },
    { "sess_zero",                  {{1,0,5}, NO, NO, NO}, -1, 0 },
    { "sess_large",                 {{1,123456,5}, NO, NO, NO}, -1, 0 },
    { "sess_int_max",               {{1,INT_MAX,5}, NO, NO, NO}, -1, 0 },
    { "sess_negative",              {{1,-5,5}, NO, NO, NO}, -1, 0 },
    { "sess_int_min",               {{1,INT_MIN,5}, NO, NO, NO}, -1, 0 },
    { "same_session_number_twice",  {{1,3,5},{1,3,6}, NO, NO}, -1, 0 },
    { "same_fd_twice",              {{1,1,5},{1,2,5}, NO, NO}, -1, 0 },
    { "fd_zero_valid_descriptor",   {{1,1,0}, NO, NO, NO}, -1, 0 },
    { "fd_zero_and_open",           {{1,1,0},{1,2,6}, NO, NO}, -1, 0 },
    { "fd_int_max",                 {{1,1,INT_MAX}, NO, NO, NO}, -1, 0 },
    { "fd_negative_large",          {{1,1,INT_MIN}, NO, NO, NO}, -1, 0 },
    { NULL, {NO, NO, NO, NO}, -1, 0 }
};

void construct_pipeSignalHandler_input(const mps_case_t *tc)
{
    for (int i = 0; i < MPS_MAXS; i++) { free(mps_sess[i]); mps_sess[i] = NULL; }
    memset(&mps_queue, 0, sizeof(mps_queue));
    for (int i = 0; i < MPS_MAXS; i++) {
        if (!tc->s[i].present) continue;
        csi_session_t *c = (csi_session_t *)calloc(1, sizeof(csi_session_t));
        c->csi_sess_number = tc->s[i].num; c->csi_fd = tc->s[i].fd;
        mps_sess[i] = c;
        mps_queue.items[mps_queue.n++] = (i == tc->null_entry) ? NULL : c;
    }
    memset(mps_slot, 'Z', sizeof(mps_slot));
    mps_nclose = mps_nunlink = 0; memset(mps_close_fd, 0, sizeof(mps_close_fd)); memset(mps_unlink_path, 0, sizeof(mps_unlink_path));
    mps_queue_null = tc->queue_null;
}
