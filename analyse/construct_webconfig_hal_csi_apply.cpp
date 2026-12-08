/*
 * TEST CASES / CONSTRUCTOR: construct_webconfig_hal_csi_apply
 *
 * Stand-ins: the current csi data queue (get_csi_data_queue) and the new configuration queue inside the decoded subdoc data; both hold heap csi_data_t blocks of exactly sizeof(csi_data_t)
 * (macs are {0xAA, base, 0,0,0, index}); the decoded data stand-in is poisoned past its size by the runner; csi_del_session / csi_create_session / csi_enable_session / csi_set_client_mac are
 * recorders; malloc can be made to fail (first = tmp_cli_list, second = the copy of a new session).
 * Inputs crossed: current queue missing / empty / populated, new queue NULL / empty / populated, stale sessions (1, 2, 3 consecutive, in the middle, first two of three), new sessions (1, 2),
 * unchanged / changed (enable, clients, both) sessions, mixed add+update+delete, duplicate session numbers in the new queue, NULL entries in either queue, client counts 0 / 1 / 5, the limit of
 * MAX_NUM_CSI_CLIENTS (5) distinct clients over the ENABLED new sessions (shared clients, disabled sessions ignored, exceeded), and (last) csi_client_count 6 / 7 / 20 (more than the 5 entries of
 * csi_client_list), a failing malloc for the session copy and a NULL data pointer.
 * Expected (CORRECT behaviour, independent model in the runner): when the limit is exceeded nothing changes; otherwise EVERY current session missing from the new queue is deleted (csi_del_session +
 * removed from the queue), every new session missing from the current queue is created, pushed (copy), enabled and given its comma separated client list, every changed session is enabled / given its
 * list and replaced, unchanged sessions cause no call; a missing current queue or a failing first malloc returns RETURN_ERR.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mwa.h"

alignas(16) char mwa_data_buf[sizeof(webconfig_subdoc_decoded_data_t) + MWA_PAD];
queue_t mwa_cur_queue, mwa_new_queue;
int  mwa_cur_null, mwa_mfail, mwa_mcount, mwa_ncalls; char mwa_calls[64][160];

#define NO {0,0,0,0,0}
#define S(num,en,cnt,base) {1,num,en,cnt,base}
/* name, data_null, cur_null, new_null, mfail, cur[4]{present,num,enabled,count,base}, nw[4], null_cur, null_new */
mwa_case_t mwa_suite[] = {
    { "cur_queue_null",              0,1,0,0, {S(1,1,2,1),NO,NO,NO}, {S(1,1,2,1),NO,NO,NO}, -1,-1 },
    { "malloc_tmp_list_fails",       0,0,0,1, {S(1,1,2,1),NO,NO,NO}, {S(2,1,2,2),NO,NO,NO}, -1,-1 },
    { "both_empty",                  0,0,0,0, {NO,NO,NO,NO}, {NO,NO,NO,NO}, -1,-1 },
    { "new_null_cur_empty",          0,0,1,0, {NO,NO,NO,NO}, {NO,NO,NO,NO}, -1,-1 },
    { "new_null_cur_one_removed",    0,0,1,0, {S(1,1,2,1),NO,NO,NO}, {NO,NO,NO,NO}, -1,-1 },
    { "new_empty_cur_one_stale",     0,0,0,0, {S(1,1,2,1),NO,NO,NO}, {NO,NO,NO,NO}, -1,-1 },
    { "cur_two_stale_new_none",      0,0,0,0, {S(1,1,2,1),S(2,1,2,2),NO,NO}, {NO,NO,NO,NO}, -1,-1 },
    { "cur_three_stale_new_none",    0,0,0,0, {S(1,1,2,1),S(2,1,2,2),S(3,0,1,3),NO}, {NO,NO,NO,NO}, -1,-1 },
    { "cur_stale_middle_only",       0,0,0,0, {S(1,1,2,1),S(2,1,2,2),S(3,0,1,3),NO}, {S(1,1,2,1),S(3,0,1,3),NO,NO}, -1,-1 },
    { "cur_first_two_stale_of_three",0,0,0,0, {S(1,1,2,1),S(2,1,2,2),S(3,0,1,3),NO}, {S(3,0,1,3),NO,NO,NO}, -1,-1 },
    { "cur_four_stale_new_none",     0,0,0,0, {S(1,1,1,1),S(2,1,1,2),S(3,1,1,3),S(4,1,1,4)}, {NO,NO,NO,NO}, -1,-1 },
    { "add_one_session",             0,0,0,0, {NO,NO,NO,NO}, {S(1,1,2,1),NO,NO,NO}, -1,-1 },
    { "add_two_sessions",            0,0,0,0, {NO,NO,NO,NO}, {S(1,1,2,1),S(2,0,3,2),NO,NO}, -1,-1 },
    { "add_session_five_clients",    0,0,0,0, {NO,NO,NO,NO}, {S(1,1,5,1),NO,NO,NO}, -1,-1 },
    { "add_session_count_zero",      0,0,0,0, {NO,NO,NO,NO}, {S(1,1,0,1),NO,NO,NO}, -1,-1 },
    { "add_session_count_one",       0,0,0,0, {NO,NO,NO,NO}, {S(1,0,1,1),NO,NO,NO}, -1,-1 },
    { "add_session_num_zero",        0,0,0,0, {NO,NO,NO,NO}, {S(0,1,2,1),NO,NO,NO}, -1,-1 },
    { "add_session_num_large",       0,0,0,0, {NO,NO,NO,NO}, {S(2147483647,1,2,1),NO,NO,NO}, -1,-1 },
    { "unchanged_session",           0,0,0,0, {S(1,1,2,1),NO,NO,NO}, {S(1,1,2,1),NO,NO,NO}, -1,-1 },
    { "changed_enable",              0,0,0,0, {S(1,1,2,1),NO,NO,NO}, {S(1,0,2,1),NO,NO,NO}, -1,-1 },
    { "changed_clients",             0,0,0,0, {S(1,1,2,1),NO,NO,NO}, {S(1,1,3,2),NO,NO,NO}, -1,-1 },
    { "changed_both",                0,0,0,0, {S(1,0,1,1),NO,NO,NO}, {S(1,1,4,3),NO,NO,NO}, -1,-1 },
    { "mixed_add_update_delete",     0,0,0,0, {S(1,1,2,1),S(2,1,2,2),NO,NO}, {S(2,0,2,2),S(3,1,1,3),NO,NO}, -1,-1 },
    { "dup_session_numbers_in_new",  0,0,0,0, {NO,NO,NO,NO}, {S(1,1,2,1),S(1,1,2,1),NO,NO}, -1,-1 },
    { "null_entry_in_new_first",     0,0,0,0, {NO,NO,NO,NO}, {S(1,1,2,1),S(2,1,2,2),NO,NO}, -1,0 },
    { "null_entry_in_cur",           0,0,0,0, {S(1,1,2,1),S(2,1,2,2),NO,NO}, {S(2,1,2,2),NO,NO,NO}, 0,-1 },
    { "limit_shared_macs_ok",        0,0,0,0, {NO,NO,NO,NO}, {S(1,1,3,1),S(2,1,3,1),NO,NO}, -1,-1 },
    { "limit_five_distinct_ok",      0,0,0,0, {NO,NO,NO,NO}, {S(1,1,3,1),S(2,1,2,2),NO,NO}, -1,-1 },
    { "limit_exceeded_nothing_done", 0,0,0,0, {NO,NO,NO,NO}, {S(1,1,3,1),S(2,1,3,2),NO,NO}, -1,-1 },
    { "limit_exceeded_keeps_stale",  0,0,0,0, {S(7,1,2,9),NO,NO,NO}, {S(1,1,3,1),S(2,1,3,2),NO,NO}, -1,-1 },
    { "limit_ignores_disabled",      0,0,0,0, {NO,NO,NO,NO}, {S(1,0,5,1),S(2,1,5,2),NO,NO}, -1,-1 },
    { "count_five_disabled",         0,0,0,0, {NO,NO,NO,NO}, {S(1,0,5,1),NO,NO,NO}, -1,-1 },
    { "count_five_enabled",          0,0,0,0, {NO,NO,NO,NO}, {S(1,1,5,1),NO,NO,NO}, -1,-1 },
    /* inputs that crashed the original */
    { "rej_count_6_enabled",             0,0,0,0, {NO,NO,NO,NO}, {S(1,1,6,1),NO,NO,NO}, -1,-1 },
    { "rej_count_6_disabled",            0,0,0,0, {NO,NO,NO,NO}, {S(1,0,6,1),NO,NO,NO}, -1,-1 },
    { "rej_count_7_disabled",            0,0,0,0, {NO,NO,NO,NO}, {S(1,0,7,1),NO,NO,NO}, -1,-1 },
    { "rej_count_20_disabled",           0,0,0,0, {NO,NO,NO,NO}, {S(1,0,20,1),NO,NO,NO}, -1,-1 },
    { "rej_malloc_session_copy_fails",   0,0,0,2, {NO,NO,NO,NO}, {S(1,1,2,1),NO,NO,NO}, -1,-1 },
    { "rej_data_null",                   1,0,0,0, {S(1,1,2,1),NO,NO,NO}, {S(1,1,2,1),NO,NO,NO}, -1,-1 },
    { NULL, 0,0,0,0, {NO,NO,NO,NO}, {NO,NO,NO,NO}, -1,-1 }
};

static csi_data_t *mk(const mwa_sess_t *d)
{
    csi_data_t *c = (csi_data_t *)calloc(1, sizeof(csi_data_t));     /* exactly sizeof(csi_data_t): a read past csi_client_list[4] ends in the redzone */
    c->csi_session_num = d->num; c->enabled = d->enabled; c->csi_client_count = d->count;
    for (int j = 0; j < d->count && j < CSI_CLIENT_PER_SESSION; j++) { unsigned char m[6] = { 0xAA, (unsigned char)d->base, 0, 0, 0, (unsigned char)j }; memcpy(c->csi_client_list[j], m, 6); }
    return c;
}

void construct_webconfig_hal_csi_apply_input(const mwa_case_t *tc)
{
    memset(&mwa_cur_queue, 0, sizeof(mwa_cur_queue)); memset(&mwa_new_queue, 0, sizeof(mwa_new_queue));
    for (int i = 0; i < MWA_MAXS; i++) { if (tc->cur[i].present) mwa_cur_queue.items[mwa_cur_queue.n++] = (i == tc->null_cur) ? NULL : mk(&tc->cur[i]);
                                         if (tc->nw[i].present)  mwa_new_queue.items[mwa_new_queue.n++] = (i == tc->null_new) ? NULL : mk(&tc->nw[i]); }
    memset(mwa_data_buf, 0, sizeof(mwa_data_buf));
    ((webconfig_subdoc_decoded_data_t *)mwa_data_buf)->csi_data_queue = tc->new_null ? NULL : &mwa_new_queue;
    mwa_cur_null = tc->cur_null; mwa_mfail = tc->mfail; mwa_mcount = 0; mwa_ncalls = 0; memset(mwa_calls, 0, sizeof(mwa_calls));
}
