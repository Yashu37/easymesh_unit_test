/*
 * HANDLER: process_csi_data
 *
 * process_csi_data and csi_check_timeout are copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c except the marked fix block (start fix 1 / end fix 1).  Local array: mac_addr[6] (memcpy of sta_mac).  Session arrays
 * (mac_is_connected[50], mac_list[50], last_publish_time[50]) are indexed by j < no_of_mac.  The RUNNER poisons the caller-owned inputs: the app stand-in and the csi device data stand-in (sized
 * exactly sta_mac) past their sizes.  Scaffolding: get_csi_session_queue (array queue), motion_csi_publish recorder, a fixed gettimeofday (so interval maths is deterministic).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "mpc.h"

#define WIFI_APPS 0
#define TRUE true
#define FALSE false
#define MIN_CSI_INTERVAL 100
#define __FUNCTION__ __func__
static void mpc_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mpc_print
#define wifi_util_info_print  mpc_print
#define wifi_util_error_print mpc_print
static int mpc_gettimeofday(struct timeval *tv) { tv->tv_sec = MPC_NOW_SEC; tv->tv_usec = 0; return 0; }
#define gettimeofday(a, b) mpc_gettimeofday(a)
static unsigned int queue_count(queue_t *q) { return q == NULL ? 0 : q->n; }
static void *queue_peek(queue_t *q, unsigned int i) { return i < queue_count(q) ? q->items[i] : NULL; }
static queue_t *get_csi_session_queue(void) { return mpc_queue_null ? NULL : &mpc_queue; }
static void motion_csi_publish(mac_address_t mac_address, wifi_csi_dev_t *csi_dev_data, csi_session_t *csi)
{
    if (mpc_npub < 16) { mpc_pub_sess[mpc_npub] = csi->csi_sess_number; mpc_pub_dev[mpc_npub] = csi_dev_data; }
    mpc_npub++;
}

/* --- copied verbatim from source/apps/motion/wifi_motion.c --- */
static bool csi_check_timeout(csi_session_t *csi, int client_idx, struct timeval* t_now)
{
    struct timeval interval;
    int  interval_ms_margin;
    struct timeval timeout;

    if (csi == NULL || t_now == NULL) {
        wifi_util_dbg_print(WIFI_APPS, "%s: Invalid arguments. csi %p, t_now %p\n",__func__, csi, t_now);
        return FALSE;
    }
    //Need to support the fluctuation of csi interval coming from the driver
    interval_ms_margin = csi->csi_time_interval - (MIN_CSI_INTERVAL/2);

    interval.tv_sec = (interval_ms_margin / 1000);
    interval.tv_usec = (interval_ms_margin % 1000) * 1000;
    timeradd(&(csi->last_publish_time[client_idx]), &interval, &timeout);
    if (timercmp(t_now, &timeout, >)) {
        return TRUE;
    } else {
        return FALSE;
    }
}

void process_csi_data(wifi_app_t *app, wifi_csi_dev_t *csi_dev_data)
{
    int i = 0, j = 0;
    struct timeval t_now = {0};
    bool mac_found;
    csi_session_t *csi = NULL;

    /* ---------- start fix 1: csi_dev_data is dereferenced (sta_mac memcpy / memcmp) without a NULL check ---------- */
    if (app == NULL || csi_dev_data == NULL) {
    /* ---------- end fix 1 */
        wifi_util_dbg_print(WIFI_APPS,"%s:%d NULL Pointer\n", __func__, __LINE__);
        return;
    }

    queue_t *csi_queue = get_csi_session_queue();
    if (csi_queue == NULL) {
        wifi_util_dbg_print(WIFI_APPS,"%s:%d NULL Pointer\n", __func__, __LINE__);
        return;
    }

    mac_addr_t mac_addr;
    memcpy(mac_addr, csi_dev_data->sta_mac, sizeof(mac_addr_t));

    int csi_subscribers_count = queue_count(csi_queue);
    gettimeofday(&t_now, NULL);

    for (i =0; i < csi_subscribers_count; i++) {
        mac_found = FALSE;
        csi = (csi_session_t *)queue_peek(csi_queue, i);
        if (csi == NULL || !(csi->enable && csi->subscribed && !(app->data.u.motion.paused))) {
            continue;
        }
        for (j = 0; j < csi->no_of_mac; j++) {
            if (csi->mac_is_connected[j] == FALSE) {
                continue;
            }
            if (memcmp(csi_dev_data->sta_mac, csi->mac_list[j], sizeof(mac_addr_t)) == 0) {
                mac_found = TRUE;
                break;
            }
        }
        if (mac_found == TRUE) {
            //check interval
            if (csi->csi_time_interval == MIN_CSI_INTERVAL || csi_check_timeout(csi, j, &t_now)) {
                wifi_util_dbg_print(WIFI_APPS, "%s: Publish CSI Event - MAC  %02x:%02x:%02x:%02x:%02x:%02x Session %d\n",__func__, mac_addr[0], mac_addr[1],
                                                        mac_addr[2], mac_addr[3], mac_addr[4], mac_addr[5], csi->csi_sess_number);
                motion_csi_publish(csi_dev_data->sta_mac, csi_dev_data, csi);
                csi->last_publish_time[j] = t_now;
            }
        }
    }
}

extern "C" void mpc_call(wifi_app_t *app, wifi_csi_dev_t *dev) { process_csi_data(app, dev); }
