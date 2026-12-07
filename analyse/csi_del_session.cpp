/*
 * HANDLER: csi_del_session
 *
 * csi_del_session, csi_disable_client and get_csi_session_queue are copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c.  No fixes.
 * Local array: fifo_path[64] <- snprintf(fifo_path, sizeof(fifo_path), "/tmp/csi_motion_pipe%d", n) (at most 32 characters, bounded).
 * Redirect: snprintf() -> mcd_snprintf(): real vsnprintf into a runner slot of the SAME size (64), copied back; the RUNNER poisons the slot
 * past 64 and the ctrl / app stand-ins.  Scaffolding: queue_count/queue_peek/queue_remove (array queue), get_wifictrl_obj, get_app_by_inst,
 * close/unlink/free recorders, the csi stop function recorder, print macros.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include "mcd.h"

#define WIFI_APPS 0
#define TRUE  true
#define FALSE false
#define wifi_app_inst_motion 7
static void mcd_print(int m, const char *fmt, ...) { char sc[1024]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mcd_print
#define wifi_util_info_print  mcd_print
#define wifi_util_error_print mcd_print

typedef struct { void *dummy; } wifi_apps_mgr_t;
static unsigned int queue_count(queue_t *q) { return q->n; }
static void *queue_peek(queue_t *q, unsigned int i) { return i < (unsigned)q->n ? q->items[i] : NULL; }
static void *queue_remove(queue_t *q, unsigned int i)
{ if (i >= (unsigned)q->n) return NULL; void *d = q->items[i]; for (int k = i; k + 1 < q->n; k++) q->items[k] = q->items[k + 1]; q->n--; return d; }
static void *get_wifictrl_obj(void) { return mcd_ctrl_null ? NULL : (void *)mcd_ctrl_buf; }
static wifi_app_t *get_app_by_inst(wifi_apps_mgr_t *m, int inst) { (void)m; (void)inst; return mcd_app_null ? NULL : (wifi_app_t *)mcd_app_buf; }

static int mcd_close(int fd) { mcd_closes++; mcd_close_fd = fd; return fd >= 0 ? close(fd) : -1; }
static int mcd_unlink(const char *p) { mcd_unlinks++; snprintf(mcd_unlink_path, sizeof(mcd_unlink_path), "%.63s", p); return 0; }
static void mcd_free(void *p) { if (p) { mcd_frees++; mcd_freed_num = ((csi_session_t *)p)->csi_sess_number; } free(p); }
#define close  mcd_close
#define unlink mcd_unlink
#define free   mcd_free

static int mcd_snprintf(char *out, size_t sz, const char *fmt, ...)
{
    if (sz != MCD_SLOT_SZ) { va_list a; int r; va_start(a, fmt); r = vsnprintf(out, sz, fmt, a); va_end(a); return r; }
    int r; va_list ap;
    memset(mcd_slot, 0, sz);
    va_start(ap, fmt); r = vsnprintf(mcd_slot, sz, fmt, ap); va_end(ap);
    memcpy(out, mcd_slot, sz);
    return r;
}
#define snprintf(o, n, ...) mcd_snprintf((o), (n), __VA_ARGS__)

/* --- copied verbatim from source/apps/motion/wifi_motion.c --- */
queue_t *get_csi_session_queue()
{
    wifi_app_t *wifi_app =  NULL;
    wifi_apps_mgr_t *apps_mgr;

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl == NULL) {
        wifi_util_dbg_print(WIFI_APPS, "%s:%d NULL Pointer \n", __func__, __LINE__);
        return NULL;
    }

    apps_mgr = (wifi_apps_mgr_t *)&ctrl->apps_mgr;
    if (apps_mgr == NULL){
        wifi_util_dbg_print(WIFI_APPS,"%s:%d NULL Pointer \n", __func__, __LINE__);
        return NULL;
    }

    wifi_app = get_app_by_inst(apps_mgr, wifi_app_inst_motion);
    if (wifi_app == NULL) {
        wifi_util_dbg_print(WIFI_APPS,"%s:%d NULL Pointer \n", __func__, __LINE__);
        return NULL;
    }
    queue_t *csi_queue = wifi_app->data.u.motion.csi_session_queue;
    return csi_queue;
}

static void csi_disable_client(csi_session_t *r_csi)
{
    int count = 0;
    int i = 0, j = 0, k = 0;
    csi_session_t *csi = NULL;
    bool client_in_diff_subscriber = FALSE;
    wifi_app_t *app = NULL;

    if (r_csi == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s: r_csi is NULL\n",__func__);
        return;
    }

    wifi_apps_mgr_t *apps_mgr;

    wifi_ctrl_t *ctrl = (wifi_ctrl_t *)get_wifictrl_obj();
    if (ctrl == NULL) {
        wifi_util_dbg_print(WIFI_APPS, "%s:%d NULL Pointer \n", __func__, __LINE__);
        return;
    }

    apps_mgr = (wifi_apps_mgr_t *)&ctrl->apps_mgr;
    if (apps_mgr == NULL) {
        wifi_util_dbg_print(WIFI_APPS,"%s:%d NULL Pointer \n", __func__, __LINE__);
        return;
    }
    app = get_app_by_inst(apps_mgr, wifi_app_inst_motion);
    if (app == NULL) {
        wifi_util_dbg_print(WIFI_APPS, "%s:%d assert - NULL Pointer\n", __func__, __LINE__);
        return;
    }
    queue_t *csi_queue = get_csi_session_queue();
    count = queue_count(csi_queue);

    for (j =0 ; j< r_csi->no_of_mac; j++) {
        client_in_diff_subscriber = FALSE;
        for (i = 0; i<count; i++) {
            csi = (csi_session_t *)queue_peek(csi_queue, i);

            if (csi == NULL || csi == r_csi) {
                continue;
            }
            if (!(csi->enable && csi->subscribed && !(app->data.u.motion.paused))) {
                continue;
            }

            for (k = 0; k < csi->no_of_mac; k++) {
                if (memcmp(r_csi->mac_list[j], csi->mac_list[k], sizeof(mac_address_t))== 0) {
                    //Client is also monitored by a different subscriber
                    wifi_util_info_print(WIFI_APPS, "%s: Not Disabling csi for client mac %02x..%02x\n",__func__,r_csi->mac_list[j][0],r_csi->mac_list[j][5]);
                    client_in_diff_subscriber = TRUE;
                    break;
                }
            }
            if (client_in_diff_subscriber)
                break;
        }
        if ((client_in_diff_subscriber == FALSE) && (r_csi->mac_is_connected[j] == TRUE)) {
            wifi_util_info_print(WIFI_APPS, "%s: Disabling for client mac %02x..%02x\n",__func__,r_csi->mac_list[j][0],r_csi->mac_list[j][5]);

            //need to call csi stop function to stop CSIENgine
            wifi_app_t *csi_app = app->data.u.motion.csi_app;
            if (csi_app == NULL) {
                wifi_util_info_print(WIFI_APPS, "%s:%d NULL Pointer Unable to stop CSI \n", __func__, __LINE__);
                return;
            }
            csi_app->data.u.csi.csi_fns.csi_stop_fn(csi_app, r_csi->ap_index[j], r_csi->mac_list[j], wifi_app_inst_motion);
        }
    }
}

void csi_del_session(int csi_sess_number)
{
    int count = 0;
    int i = 0;
    char fifo_path[64] = {0};
    csi_session_t *csi = NULL;

    queue_t *csi_queue = get_csi_session_queue();
    if (csi_queue == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s:%d: NULL Pointer Unable to delete session\n", __func__, __LINE__);
        return;
    }
    count = queue_count(csi_queue);
    wifi_util_info_print(WIFI_APPS, "%s: Deleting Element %d\n",__func__, csi_sess_number);
    for (i = 0; i<count; i++) {
        csi = (csi_session_t *)queue_peek(csi_queue, i);

        if (csi == NULL){
            continue;
        }

        if (csi->csi_sess_number == csi_sess_number) {
            wifi_util_dbg_print(WIFI_APPS, "%s: Found Element\n",__func__);
            queue_remove(csi_queue, i);

            //Close FIFO
            snprintf(fifo_path, sizeof(fifo_path), "/tmp/csi_motion_pipe%d", csi_sess_number);
            close(csi->csi_fd);
            csi->csi_fd = -1;
            unlink(fifo_path);

            csi_disable_client(csi);
            free(csi);
            break;
        }
    }
}

extern "C" void mcd_call(int num) { csi_del_session(num); }
