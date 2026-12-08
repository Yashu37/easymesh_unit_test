/*
 * TEST CASES / CONSTRUCTOR: construct_process_csi_data
 *
 * Stand-ins: the motion session queue (heap csi_session_t; macs {0xAA, base, 0,0,0, index}, "ago" = ms since the last publish of every client, "conn" = bitmask of connected clients),
 * the app (paused flag) and the csi device data (sta_mac only; its buffer is poisoned past sta_mac by the runner).  Time is fixed (now = 1000000.000000 s).
 * Inputs crossed: app / queue NULL, paused app, enable / subscribed / connected flags, no_of_mac 0 / 1 / 3 / 50, the MAC at the first / middle / last index or absent, the same MAC in several sessions or
 * twice in one session, a NULL queue entry, csi_time_interval 100 (always publish), 150 / 500 / 1000 / 30000 and values below MIN_CSI_INTERVAL (99, 50, 0), elapsed time just below / at / just above the
 * interval margin (interval - 50 ms), never published, and (last) a NULL device data pointer.
 * Expected (CORRECT behaviour, independent model in the runner): a session publishes once iff it is enabled, subscribed, the app is not paused, the sta MAC is in its list at a CONNECTED index and
 * (interval == 100 or now > last + (interval - 50) ms); the matching client's last_publish_time becomes now and nothing else in any session changes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mpc.h"

alignas(16) char mpc_app_buf[sizeof(wifi_app_t) + MPC_PAD];
alignas(16) char mpc_dev_buf[sizeof(wifi_csi_dev_t) + MPC_PAD];
queue_t mpc_queue;
csi_session_t *mpc_sess[MPC_MAXS];
int mpc_queue_null, mpc_npub, mpc_pub_sess[16]; void *mpc_pub_dev[16];

#define NO {0,0,0,0,0,0,0,0}
#define S(num,en,sub,iv,n,conn,base,ago) {1,en,sub,iv,n,conn,base,ago}
/* name, app_null, queue_null, paused, dev_null, tbase, tidx, s[3]{present,enable,sub,interval,nmac,conn,base,ago}, null_entry */
mpc_case_t mpc_suite[] = {
    { "app_null",                   1,0,0,0, 1,1, {S(1,1,1,500,3,7,1,-1), NO, NO}, -1 },
    { "queue_null",                 0,1,0,0, 1,1, {S(1,1,1,500,3,7,1,-1), NO, NO}, -1 },
    { "empty_queue",                0,0,0,0, 1,1, {NO, NO, NO}, -1 },
    { "publish_never_published",    0,0,0,0, 1,1, {S(1,1,1,500,3,7,1,-1), NO, NO}, -1 },
    { "interval_min_100_always",    0,0,0,0, 1,1, {S(1,1,1,100,3,7,1,0), NO, NO}, -1 },
    { "interval_500_ago_449",       0,0,0,0, 1,1, {S(1,1,1,500,3,7,1,449), NO, NO}, -1 },
    { "interval_500_ago_450",       0,0,0,0, 1,1, {S(1,1,1,500,3,7,1,450), NO, NO}, -1 },
    { "interval_500_ago_451",       0,0,0,0, 1,1, {S(1,1,1,500,3,7,1,451), NO, NO}, -1 },
    { "interval_500_ago_1000",      0,0,0,0, 1,1, {S(1,1,1,500,3,7,1,1000), NO, NO}, -1 },
    { "interval_150_ago_100",       0,0,0,0, 1,1, {S(1,1,1,150,3,7,1,100), NO, NO}, -1 },
    { "interval_150_ago_101",       0,0,0,0, 1,1, {S(1,1,1,150,3,7,1,101), NO, NO}, -1 },
    { "interval_1000_ago_900",      0,0,0,0, 1,1, {S(1,1,1,1000,3,7,1,900), NO, NO}, -1 },
    { "interval_1000_ago_1000",     0,0,0,0, 1,1, {S(1,1,1,1000,3,7,1,1000), NO, NO}, -1 },
    { "interval_30000_ago_29900",   0,0,0,0, 1,1, {S(1,1,1,30000,3,7,1,29900), NO, NO}, -1 },
    { "interval_30000_ago_30000",   0,0,0,0, 1,1, {S(1,1,1,30000,3,7,1,30000), NO, NO}, -1 },
    { "interval_99_ago_0",          0,0,0,0, 1,1, {S(1,1,1,99,3,7,1,0), NO, NO}, -1 },
    { "interval_50_ago_0",          0,0,0,0, 1,1, {S(1,1,1,50,3,7,1,0), NO, NO}, -1 },
    { "interval_0_ago_0",           0,0,0,0, 1,1, {S(1,1,1,0,3,7,1,0), NO, NO}, -1 },
    { "session_disabled",           0,0,0,0, 1,1, {S(1,0,1,500,3,7,1,-1), NO, NO}, -1 },
    { "session_not_subscribed",     0,0,0,0, 1,1, {S(1,1,0,500,3,7,1,-1), NO, NO}, -1 },
    { "app_paused",                 0,0,1,0, 1,1, {S(1,1,1,500,3,7,1,-1), NO, NO}, -1 },
    { "client_not_connected",       0,0,0,0, 1,1, {S(1,1,1,500,3,5,1,-1), NO, NO}, -1 },
    { "unknown_mac",                0,0,0,0, 1,9, {S(1,1,1,500,3,7,1,-1), NO, NO}, -1 },
    { "other_base_mac",             0,0,0,0, 2,1, {S(1,1,1,500,3,7,1,-1), NO, NO}, -1 },
    { "no_of_mac_zero",             0,0,0,0, 1,0, {S(1,1,1,500,0,7,1,-1), NO, NO}, -1 },
    { "match_first_index",          0,0,0,0, 1,0, {S(1,1,1,500,3,7,1,-1), NO, NO}, -1 },
    { "match_last_index_of_3",      0,0,0,0, 1,2, {S(1,1,1,500,3,7,1,-1), NO, NO}, -1 },
    { "match_index_beyond_count",   0,0,0,0, 1,3, {S(1,1,1,500,3,15,1,-1), NO, NO}, -1 },
    { "no_of_mac_50_match_last",    0,0,0,0, 1,49, {S(1,1,1,500,50,0x3FFFFFFFFFFFFULL,1,-1), NO, NO}, -1 },
    { "no_of_mac_50_not_found",     0,0,0,0, 2,49, {S(1,1,1,500,50,0x3FFFFFFFFFFFFULL,1,-1), NO, NO}, -1 },
    { "two_sessions_same_mac_both", 0,0,0,0, 1,1, {S(1,1,1,500,3,7,1,-1), S(2,1,1,100,3,7,1,0), NO}, -1 },
    { "two_sessions_one_disabled",  0,0,0,0, 1,1, {S(1,0,1,500,3,7,1,-1), S(2,1,1,500,3,7,1,-1), NO}, -1 },
    { "two_sessions_other_mac",     0,0,0,0, 1,1, {S(1,1,1,500,3,7,1,-1), S(2,1,1,500,3,7,2,-1), NO}, -1 },
    { "three_sessions_mixed",       0,0,0,0, 1,2, {S(1,1,1,500,3,7,1,-1), S(2,1,0,500,3,7,1,-1), S(3,1,1,150,3,7,1,200)}, -1 },
    { "null_entry_first",           0,0,0,0, 1,1, {S(1,1,1,500,3,7,1,-1), S(2,1,1,500,3,7,1,-1), NO}, 0 },
    { "null_entry_middle",          0,0,0,0, 1,1, {S(1,1,1,500,3,7,1,-1), S(2,1,1,500,3,7,1,-1), S(3,1,1,500,3,7,1,-1)}, 1 },
    /* inputs that crash the original: run LAST */
    { "dev_data_null",              0,0,0,1, 1,1, {S(1,1,1,500,3,7,1,-1), NO, NO}, -1 },
    { NULL, 0,0,0,0, 0,0, {NO, NO, NO}, -1 }
};

void construct_process_csi_data_input(const mpc_case_t *tc)
{
    for (int i = 0; i < MPC_MAXS; i++) { free(mpc_sess[i]); mpc_sess[i] = NULL; }
    memset(&mpc_queue, 0, sizeof(mpc_queue));
    for (int i = 0; i < MPC_MAXS; i++) {
        if (!tc->s[i].present) continue;
        const mpc_sess_t *d = &tc->s[i];
        csi_session_t *c = (csi_session_t *)calloc(1, sizeof(csi_session_t));
        c->enable = d->enable; c->subscribed = d->sub; c->csi_time_interval = d->interval; c->no_of_mac = d->nmac; c->csi_sess_number = i + 1; c->csi_fd = -1;
        for (int j = 0; j < MAX_CSI_CLIENTS_PER_SESSION; j++) {
            c->mac_is_connected[j] = (d->conn >> j) & 1;
            unsigned char m[6] = { 0xAA, (unsigned char)d->base, 0, 0, 0, (unsigned char)j };
            memcpy(c->mac_list[j], m, 6);
            if (d->ago >= 0) { long long us = (long long)MPC_NOW_SEC * 1000000LL - (long long)d->ago * 1000LL; c->last_publish_time[j].tv_sec = us / 1000000; c->last_publish_time[j].tv_usec = us % 1000000; }
            else { c->last_publish_time[j].tv_sec = 0; c->last_publish_time[j].tv_usec = 0; }
        }
        mpc_sess[i] = c;
        mpc_queue.items[mpc_queue.n++] = (i == tc->null_entry) ? NULL : c;
    }
    memset(mpc_app_buf, 0, sizeof(mpc_app_buf)); memset(mpc_dev_buf, 0, sizeof(mpc_dev_buf));
    ((wifi_app_t *)mpc_app_buf)->data.u.motion.paused = tc->paused;
    unsigned char sm[6] = { 0xAA, (unsigned char)tc->tbase, 0, 0, 0, (unsigned char)tc->tidx };
    memcpy(((wifi_csi_dev_t *)mpc_dev_buf)->sta_mac, sm, 6);
    mpc_queue_null = tc->queue_null; mpc_npub = 0; memset(mpc_pub_sess, 0, sizeof(mpc_pub_sess)); memset(mpc_pub_dev, 0, sizeof(mpc_pub_dev));
}
