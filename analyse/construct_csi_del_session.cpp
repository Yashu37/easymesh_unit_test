/*
 * TEST CASES / CONSTRUCTOR: construct_csi_del_session
 *
 * Stand-ins: an array queue (the session queue of the motion app), a ctrl and a motion app (poisonable buffers), a csi app whose stop function
 * records its arguments.  Sessions are malloc'ed (the function frees the deleted one).  A session has: number, enable, subscribed, number of
 * client macs (0..50), which macs are connected, a mac base byte (sessions with the same base share their client macs) and an open fd or -1.
 * Inputs crossed: session found as first / middle / last entry, not found, empty queue, NULL queue entries, duplicate session numbers, ctrl NULL,
 * app NULL, csi app NULL, app paused, other subscriber enabled / disabled / unsubscribed monitoring the same client, no / some / all / 50 macs
 * connected, fd -1 / a real open fd, session numbers 0, -1, INT_MAX, INT_MIN (the fifo path must stay inside fifo_path[64]).
 * Expected (CORRECT behaviour): the deleted session leaves the queue and is freed exactly once, its fifo "/tmp/csi_motion_pipe<n>" is unlinked,
 * a valid fd is closed, CSI is stopped for every connected client that no other enabled+subscribed+unpaused session monitors; nothing else changes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include "mcd.h"

char   mcd_slot[MCD_SLOT_SZ + MCD_PAD];
alignas(16) char mcd_ctrl_buf[sizeof(wifi_ctrl_t) + MCD_PAD];
alignas(16) char mcd_app_buf[sizeof(wifi_app_t) + MCD_PAD];
alignas(16) char mcd_csiapp_buf[sizeof(wifi_app_t) + MCD_PAD];
queue_t mcd_queue;
csi_session_t *mcd_sess[MCD_MAXS];
int  mcd_frees, mcd_freed_num, mcd_unlinks, mcd_closes, mcd_close_fd, mcd_nstops, mcd_ctrl_null, mcd_app_null;
char mcd_unlink_path[MCD_SLOT_SZ];
int  mcd_stop_ap[64], mcd_stop_inst[64];
unsigned char mcd_stop_mac[64][6];
int  mcd_open_fd[MCD_MAXS];

static void mcd_stop(wifi_app_t *a, int ap, unsigned char *mac, int inst)
{ (void)a; if (mcd_nstops < 64) { mcd_stop_ap[mcd_nstops] = ap; mcd_stop_inst[mcd_nstops] = inst; memcpy(mcd_stop_mac[mcd_nstops], mac, 6); } mcd_nstops++; }

#define S0 {0}
#define NS -1
/* name, target, s[4]{present,num,enable,sub,nmac,conn,base,fd}, null_entry, ctrl_null, app_null, csi_app_null, paused */
mcd_case_t mcd_suite[] = {
    { "single_no_macs",            5, {{1,5,1,1,0,0,1,0}, S0, S0, S0}, NS, 0,0,0,0 },
    { "not_found",                 9, {{1,5,1,1,2,1,1,0}, {1,6,1,1,2,1,2,0}, S0, S0}, NS, 0,0,0,0 },
    { "empty_queue",               5, {S0, S0, S0, S0}, NS, 0,0,0,0 },
    { "ctrl_null",                 5, {{1,5,1,1,2,1,1,0}, S0, S0, S0}, NS, 1,0,0,0 },
    { "app_null",                  5, {{1,5,1,1,2,1,1,0}, S0, S0, S0}, NS, 0,1,0,0 },
    { "first_of_three",            1, {{1,1,1,1,2,1,1,0}, {1,2,1,1,2,1,2,0}, {1,3,1,1,2,1,3,0}, S0}, NS, 0,0,0,0 },
    { "middle_of_three",           2, {{1,1,1,1,2,1,1,0}, {1,2,1,1,2,1,2,0}, {1,3,1,1,2,1,3,0}, S0}, NS, 0,0,0,0 },
    { "last_of_three",             3, {{1,1,1,1,2,1,1,0}, {1,2,1,1,2,1,2,0}, {1,3,1,1,2,1,3,0}, S0}, NS, 0,0,0,0 },
    { "duplicate_numbers",         4, {{1,4,1,1,1,1,1,0}, {1,4,1,1,1,1,2,0}, S0, S0}, NS, 0,0,0,0 },
    { "null_entry_before_match",   2, {{1,1,1,1,1,1,1,0}, {1,2,1,1,1,1,2,0}, S0, S0}, 0, 0,0,0,0 },
    { "one_mac_connected",         1, {{1,1,1,1,1,1,1,0}, S0, S0, S0}, NS, 0,0,0,0 },
    { "macs_not_connected",        1, {{1,1,1,1,3,0,1,0}, S0, S0, S0}, NS, 0,0,0,0 },
    { "even_macs_connected",       1, {{1,1,1,1,4,2,1,0}, S0, S0, S0}, NS, 0,0,0,0 },
    { "shared_with_active_sub",    1, {{1,1,1,1,3,1,7,0}, {1,2,1,1,3,1,7,0}, S0, S0}, NS, 0,0,0,0 },
    { "shared_other_disabled",     1, {{1,1,1,1,3,1,7,0}, {1,2,0,1,3,1,7,0}, S0, S0}, NS, 0,0,0,0 },
    { "shared_other_unsubscribed", 1, {{1,1,1,1,3,1,7,0}, {1,2,1,0,3,1,7,0}, S0, S0}, NS, 0,0,0,0 },
    { "shared_but_app_paused",     1, {{1,1,1,1,3,1,7,0}, {1,2,1,1,3,1,7,0}, S0, S0}, NS, 0,0,0,1 },
    { "other_session_other_macs",  1, {{1,1,1,1,3,1,7,0}, {1,2,1,1,3,1,8,0}, S0, S0}, NS, 0,0,0,0 },
    { "shared_partly",             1, {{1,1,1,1,4,1,7,0}, {1,2,1,1,2,1,7,0}, S0, S0}, NS, 0,0,0,0 },
    { "csi_app_null_connected",    1, {{1,1,1,1,3,1,1,0}, S0, S0, S0}, NS, 0,0,1,0 },
    { "csi_app_null_not_connected",1, {{1,1,1,1,3,0,1,0}, S0, S0, S0}, NS, 0,0,1,0 },
    { "fifty_macs_connected",      1, {{1,1,1,1,50,1,1,0}, S0, S0, S0}, NS, 0,0,0,0 },
    { "fifty_macs_other_has_fifty",1, {{1,1,1,1,50,1,5,0}, {1,2,1,1,50,1,5,0}, S0, S0}, NS, 0,0,0,0 },
    { "valid_fd_closed",           1, {{1,1,1,1,1,1,1,1}, S0, S0, S0}, NS, 0,0,0,0 },
    { "session_number_zero",       0, {{1,0,1,1,1,1,1,0}, S0, S0, S0}, NS, 0,0,0,0 },
    { "session_number_minus_1",   -1, {{1,-1,1,1,1,1,1,0}, S0, S0, S0}, NS, 0,0,0,0 },
    { "session_number_int_max",   INT_MAX, {{1,INT_MAX,1,1,1,1,1,0}, S0, S0, S0}, NS, 0,0,0,0 },
    { "session_number_int_min",   INT_MIN, {{1,INT_MIN,1,1,1,1,1,0}, S0, S0, S0}, NS, 0,0,0,0 },
    { "four_sessions_delete_third",3, {{1,1,1,1,2,1,1,0}, {1,2,1,1,2,1,2,0}, {1,3,1,1,2,1,2,0}, {1,4,1,1,2,1,4,0}}, NS, 0,0,0,0 },
    { NULL, 0, {S0, S0, S0, S0}, 0, 0, 0, 0, 0 }
};

void construct_csi_del_session_input(const mcd_case_t *tc)
{
    for (int i = 0; i < mcd_queue.n; i++) free(mcd_queue.items[i]);     /* sessions the previous case left behind */
    memset(&mcd_queue, 0, sizeof(mcd_queue));
    memset(mcd_ctrl_buf, 0, sizeof(mcd_ctrl_buf));
    memset(mcd_app_buf, 0, sizeof(mcd_app_buf));
    memset(mcd_csiapp_buf, 0, sizeof(mcd_csiapp_buf));
    wifi_app_t *app = (wifi_app_t *)mcd_app_buf, *csiapp = (wifi_app_t *)mcd_csiapp_buf;
    csiapp->data.u.csi.csi_fns.csi_stop_fn = mcd_stop;
    app->data.u.motion.csi_session_queue = &mcd_queue;
    app->data.u.motion.csi_app = tc->csi_app_null ? NULL : csiapp;
    app->data.u.motion.paused = tc->paused;
    mcd_ctrl_null = tc->ctrl_null; mcd_app_null = tc->app_null;
    for (int i = 0; i < MCD_MAXS; i++) {
        mcd_sess[i] = NULL; mcd_open_fd[i] = -1;
        if (!tc->s[i].present) continue;
        csi_session_t *c = (csi_session_t *)calloc(1, sizeof(csi_session_t));
        c->csi_sess_number = tc->s[i].num; c->enable = tc->s[i].enable; c->subscribed = tc->s[i].sub;
        c->no_of_mac = tc->s[i].nmac; c->csi_fd = -1;
        if (tc->s[i].fd) { mcd_open_fd[i] = open("/dev/null", O_RDONLY); c->csi_fd = mcd_open_fd[i]; }
        for (int j = 0; j < tc->s[i].nmac; j++) {
            c->mac_is_connected[j] = tc->s[i].conn == 1 || (tc->s[i].conn == 2 && j % 2 == 0);
            c->ap_index[j] = 100 + j;
            unsigned char m[6] = { 0xAA, (unsigned char)tc->s[i].base, 0, 0, 0, (unsigned char)j };
            memcpy(c->mac_list[j], m, 6);
        }
        mcd_sess[i] = c;
        mcd_queue.items[mcd_queue.n++] = (tc->null_entry == i) ? NULL : c;
        if (tc->null_entry == i) { free(c); mcd_sess[i] = NULL; }
    }
    mcd_frees = mcd_unlinks = mcd_closes = mcd_nstops = 0; mcd_close_fd = -2; mcd_freed_num = 0x5A5A5A5A;
    memset(mcd_unlink_path, 0, sizeof(mcd_unlink_path));
}
