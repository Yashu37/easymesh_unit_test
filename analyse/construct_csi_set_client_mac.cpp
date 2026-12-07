/*
 * TEST CASES / CONSTRUCTOR: construct_csi_set_client_mac
 *
 * Stand-ins: an array queue holding the session under test (number 5, entry 0, heap block) and an optional other session (number 6), a ctrl and a motion app
 * (poisonable buffers) and a csi app whose start / stop functions record their arguments.  getApIndexfromClientMac() answers 100 + last byte for an even last
 * byte (connected) and -1 for an odd one.  A session has enable / subscribed flags, a client count, which macs are connected (1 all, 2 even indexes), and a mac
 * base byte (macs are {0xAA, base, 0, 0, 0, index}; two sessions with the same base share their clients).  Old ap_index values are 100 + index.
 * Inputs crossed: empty list, one to fifty clients ("aa:bb:cc:dd:ee:02" and "aabbccddee04" forms, even / odd last byte), empty tokens (leading / trailing / double commas),
 * lists longer than the 649 characters mac_list[650] holds (51 and 60 clients), session enabled / subscribed or not, csi app missing, session absent, ctrl / app / list NULL,
 * an old configuration of 1 to 50 clients replaced by a shorter / equal / longer / empty list, old clients shared with another enabled+subscribed (or disabled /
 * unsubscribed / app paused) session, and (last) lists of 51 to 325 one-character tokens.
 * Expected (CORRECT behaviour, independent model in the runner): with no ctrl / app / list / session nothing changes; an old configuration is disabled (CSI stopped for
 * every connected client nobody else monitors) and cleared completely (mac, connected flag AND ap_index = -1 for every old entry); each token (at most
 * MAX_CSI_CLIENTS_PER_SESSION = 50) is stored with its ap index / connected flag (CSI started when the session is enabled and subscribed and a csi app exists) and
 * last_publish_time is set for the stored clients; nothing outside the 50-entry arrays is written.  The clamp_* cases (51+ one-character tokens) overran the original; the stale ap_index cases (old configuration of 2+ clients replaced by a shorter list) failed it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mcm.h"

char   mcm_slot[MCM_SLOT_SZ + MCM_PAD];
char   mcm_in[MCM_INBUF];
alignas(16) char mcm_ctrl_buf[sizeof(wifi_ctrl_t) + MCM_PAD];
alignas(16) char mcm_app_buf[sizeof(wifi_app_t) + MCM_PAD];
alignas(16) char mcm_csiapp_buf[sizeof(wifi_app_t) + MCM_PAD];
queue_t mcm_queue;
csi_session_t *mcm_sess[MCM_MAXS];
int  mcm_ctrl_null, mcm_app_null, mcm_nstops, mcm_nstarts;
int  mcm_stop_ap[256], mcm_start_ap[256];
unsigned char mcm_stop_mac[256][6], mcm_start_mac[256][6];

static int mcm_start(void *a, unsigned int ap, mac_addr_t mac, int inst) { (void)a; (void)inst; if (mcm_nstarts < 256) { mcm_start_ap[mcm_nstarts] = ap; memcpy(mcm_start_mac[mcm_nstarts], mac, 6); } mcm_nstarts++; return 0; }
static int mcm_stop(void *a, unsigned int ap, mac_addr_t mac, int inst) { (void)a; (void)inst; if (mcm_nstops < 256) { mcm_stop_ap[mcm_nstops] = ap; memcpy(mcm_stop_mac[mcm_nstops], mac, 6); } mcm_nstops++; return 0; }

#define NO {0,0,0,0,0,0,0}
#define SS(en,sub,n,conn,base) {1,en,sub,n,conn,base,0}
#define L1 "aa:bb:cc:dd:ee:02"
#define L2 "aa:bb:cc:dd:ee:03"
#define L3 "aabbccddee04"
#define L4 "aa:bb:cc:dd:ee:06"
#define L5 "aa:bb:cc:dd:ee:07"
/* name, list, gen, gen_kind, list_null, session, s[2]{present,enable,sub,nmac,conn,base,0}, ctrl_null, app_null, csi_app_null, paused */
mcm_case_t mcm_suite[] = {
    { "empty_list_no_old",         "",                         0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "one_mac_colon_connected",   L1,                         0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "one_mac_colon_odd",         L2,                         0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "one_mac_plain",             L3,                         0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "two_macs",                  L1 "," L2,                  0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "five_macs_mixed",           L1 "," L2 "," L3 "," L4 "," L5, 0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "trailing_comma",            L1 ",",                     0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "leading_comma",             "," L1,                     0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "double_comma",              L1 ",," L4,                 0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "only_commas",               ",,,",                      0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "enabled_not_subscribed",    L1 "," L4,                  0,0,0,5, {SS(1,0,0,0,1), NO}, 0,0,0,0 },
    { "subscribed_not_enabled",    L1 "," L4,                  0,0,0,5, {SS(0,1,0,0,1), NO}, 0,0,0,0 },
    { "enabled_sub_csi_app_null",  L1 "," L4,                  0,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,1,0 },
    { "forty_nine_macs",           NULL,                      49,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "fifty_macs_exact",          NULL,                      50,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "fifty_one_macs_truncated",  NULL,                      51,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "sixty_macs_truncated",      NULL,                      60,0,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "old3_new1",                 L1,                         0,0,0,5, {SS(1,1,3,1,1), NO}, 0,0,0,0 },
    { "old3_empty_list",           "",                         0,0,0,5, {SS(1,1,3,1,1), NO}, 0,0,0,0 },
    { "old2_new2",                 L1 "," L4,                  0,0,0,5, {SS(1,1,2,1,1), NO}, 0,0,0,0 },
    { "old1_new3",                 L1 "," L4 "," L3,           0,0,0,5, {SS(1,1,1,1,1), NO}, 0,0,0,0 },
    { "old_even_connected_only",   L1,                         0,0,0,5, {SS(1,1,4,2,1), NO}, 0,0,0,0 },
    { "old_none_connected",        L1,                         0,0,0,5, {SS(1,1,3,0,1), NO}, 0,0,0,0 },
    { "old_shared_other_active",   L1,                         0,0,0,5, {SS(1,1,3,1,7), SS(1,1,3,1,7)}, 0,0,0,0 },
    { "old_shared_other_disabled", L1,                         0,0,0,5, {SS(1,1,3,1,7), SS(0,1,3,1,7)}, 0,0,0,0 },
    { "old_shared_other_unsub",    L1,                         0,0,0,5, {SS(1,1,3,1,7), SS(1,0,3,1,7)}, 0,0,0,0 },
    { "old_shared_app_paused",     L1,                         0,0,0,5, {SS(1,1,3,1,7), SS(1,1,3,1,7)}, 0,0,0,1 },
    { "old_other_has_other_macs",  L1,                         0,0,0,5, {SS(1,1,3,1,7), SS(1,1,3,1,8)}, 0,0,0,0 },
    { "old_csi_app_null",          L1,                         0,0,0,5, {SS(1,1,3,1,1), NO}, 0,0,1,0 },
    { "old50_empty_list",          "",                         0,0,0,5, {SS(1,1,50,1,1), NO}, 0,0,0,0 },
    { "old50_new50",               NULL,                      50,0,0,5, {SS(1,1,50,1,1), NO}, 0,0,0,0 },
    { "session_absent",            L1,                         0,0,0,9, {SS(1,1,2,1,1), NO}, 0,0,0,0 },
    { "ctrl_null",                 L1,                         0,0,0,5, {SS(1,1,2,1,1), NO}, 1,0,0,0 },
    { "app_null",                  L1,                         0,0,0,5, {SS(1,1,2,1,1), NO}, 0,1,0,0 },
    { "list_null",                 NULL,                       0,0,1,5, {SS(1,1,2,1,1), NO}, 0,0,0,0 },
    /* inputs that crashed the original (one-character tokens: more than 50 indexed csi->mac_list[] / ap_index[] / mac_is_connected[] / last_publish_time[] past 50) */
    { "clamp_short_tokens_51",           NULL,                      51,1,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "clamp_short_tokens_60",           NULL,                      60,1,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "clamp_short_tokens_100",          NULL,                     100,1,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "clamp_short_tokens_200",          NULL,                     200,1,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { "clamp_short_tokens_325",          NULL,                     325,1,0,5, {SS(1,1,0,0,1), NO}, 0,0,0,0 },
    { NULL, NULL, 0, 0, 0, 0, {NO, NO}, 0, 0, 0, 0 }
};

void construct_csi_set_client_mac_input(const mcm_case_t *tc)
{
    for (int i = 0; i < MCM_MAXS; i++) { free(mcm_sess[i]); mcm_sess[i] = NULL; }
    memset(&mcm_queue, 0, sizeof(mcm_queue));
    memset(mcm_ctrl_buf, 0, sizeof(mcm_ctrl_buf));
    memset(mcm_app_buf, 0, sizeof(mcm_app_buf));
    memset(mcm_csiapp_buf, 0, sizeof(mcm_csiapp_buf));
    wifi_app_t *app = (wifi_app_t *)mcm_app_buf, *csiapp = (wifi_app_t *)mcm_csiapp_buf;
    csiapp->data.u.csi.csi_fns.csi_start_fn = mcm_start;
    csiapp->data.u.csi.csi_fns.csi_stop_fn = mcm_stop;
    app->data.u.motion.csi_session_queue = &mcm_queue;
    app->data.u.motion.csi_app = tc->csi_app_null ? NULL : csiapp;
    app->data.u.motion.paused = tc->paused;
    mcm_ctrl_null = tc->ctrl_null; mcm_app_null = tc->app_null;
    for (int i = 0; i < MCM_MAXS; i++) {
        if (!tc->s[i].present) continue;
        csi_session_t *c = (csi_session_t *)calloc(1, sizeof(csi_session_t));
        c->csi_sess_number = 5 + i; c->enable = tc->s[i].enable; c->subscribed = tc->s[i].sub;
        c->csi_time_interval = 777; c->csi_fd = 42; c->no_of_mac = tc->s[i].nmac;
        for (int j = 0; j < tc->s[i].nmac; j++) {
            c->mac_is_connected[j] = tc->s[i].conn == 1 || (tc->s[i].conn == 2 && j % 2 == 0);
            c->ap_index[j] = 100 + j;
            unsigned char m[6] = { 0xAA, (unsigned char)tc->s[i].base, 0, 0, 0, (unsigned char)j };
            memcpy(c->mac_list[j], m, 6);
        }
        mcm_sess[i] = c;
        mcm_queue.items[mcm_queue.n++] = c;
    }
    /* the caller-owned list */
    memset(mcm_in, 'Z', sizeof(mcm_in));
    char *p = mcm_in;
    if (tc->gen > 0) {
        for (int k = 0; k < tc->gen; k++) {
            if (k) *p++ = ',';
            if (tc->gen_kind == 0) p += sprintf(p, "0a0b0c0d%02x%02x", (k >> 8) & 0xff, k & 0xff);
            else *p++ = '1';
        }
        *p = '\0';
    } else if (tc->list) {
        strcpy(p, tc->list);
    } else {
        *p = '\0';
    }
    mcm_nstops = mcm_nstarts = 0;
}
