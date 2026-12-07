/*
 * HANDLER: csi_set_client_mac
 *
 * csi_set_client_mac is copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c except the marked fix blocks (start fix N / end fix N).  Callees copied VERBATIM as well: csi_get_session (original,
 * lookup path only), csi_disable_client, get_csi_session_queue (wifi_motion.c) and str_to_mac_bytes (source/utils/wifi_util.c).
 * Local arrays: mac_list[650] <- snprintf(mac_list, MAX_CSI_CLIENTMACLIST_STR, "%s", r_mac_list) (bounded), then tokenised in place by strtok_r; the tokens fill
 * csi->mac_list[mac_ctr] / ap_index[mac_ctr] / mac_is_connected[mac_ctr] (arrays of MAX_CSI_CLIENTS_PER_SESSION = 50) with mac_ctr counting tokens; csi->last_publish_time[i]
 * is written for i < no_of_mac.
 * Redirect: snprintf() of size 650 -> runner slot of the SAME size (650), copied back; the RUNNER poisons the slot past 650, the ctrl / app / csi app stand-ins and
 * the caller-owned input list (a runner buffer holding the list, poisoned after its terminating NUL).  The csi session is a heap block (redzones).
 * Scaffolding: array queue, get_wifictrl_obj / get_app_by_inst, getApIndexfromClientMac (even last byte -> ap 100 + byte, odd -> -1), start / stop recorders, print macros.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <sys/stat.h>
#include "mcm.h"

#define WIFI_APPS 0
#define WIFI_WEBCONFIG 0
#define TRUE  true
#define FALSE false
#define MIN_MAC_LEN 12
#define wifi_app_inst_motion 7
#define mac_addr_str_t char
typedef mac_addr_t mac_addr_t_unused;
static void mcm_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mcm_print
#define wifi_util_info_print  mcm_print
#define wifi_util_error_print mcm_print

typedef struct { void *dummy; } wifi_apps_mgr_t;
static unsigned int queue_count(queue_t *q) { return q == NULL ? 0 : q->n; }
static void *queue_peek(queue_t *q, unsigned int i) { return i < queue_count(q) ? q->items[i] : NULL; }
static signed char queue_push(queue_t *q, void *d) { (void)q; (void)d; return 0; }
static void *get_wifictrl_obj(void) { return mcm_ctrl_null ? NULL : (void *)mcm_ctrl_buf; }
static wifi_app_t *get_app_by_inst(wifi_apps_mgr_t *m, int inst) { (void)m; (void)inst; return mcm_app_null ? NULL : (wifi_app_t *)mcm_app_buf; }
static int getApIndexfromClientMac(char *mac) { unsigned char b = (unsigned char)mac[5]; return (b % 2 == 0) ? 100 + b : -1; }
static int mcm_mkfifo(const char *p, mode_t m) { (void)p; (void)m; return 0; }
#define mkfifo mcm_mkfifo

static int mcm_snprintf(char *out, size_t sz, const char *fmt, ...)
{
    if (sz != MCM_SLOT_SZ) { va_list a; int r; va_start(a, fmt); r = vsnprintf(out, sz, fmt, a); va_end(a); return r; }
    int r; va_list ap;
    memset(mcm_slot, 0, sz);
    va_start(ap, fmt); r = vsnprintf(mcm_slot, sz, fmt, ap); va_end(ap);
    memcpy(out, mcm_slot, sz);
    return r;
}
#define snprintf(o, n, ...) mcm_snprintf((o), (n), __VA_ARGS__)

/* --- copied verbatim from source/utils/wifi_util.c --- */
static void str_to_mac_bytes (char *key, mac_addr_t bmac) {   /* "static" added so this verbatim copy links next to other harnesses that define it */
    unsigned int mac[6];

    if (strlen(key) == 0) {
        wifi_util_dbg_print(WIFI_WEBCONFIG,"%s:%d: Input mac address is empty.\n", __func__, __LINE__);
        return;
    }

    if(strlen(key) > MIN_MAC_LEN)
        sscanf(key, "%02x:%02x:%02x:%02x:%02x:%02x",
                &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]);
    else
        sscanf(key, "%02x%02x%02x%02x%02x%02x",
                &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]);
    bmac[0] = mac[0]; bmac[1] = mac[1]; bmac[2] = mac[2];
    bmac[3] = mac[3]; bmac[4] = mac[4]; bmac[5] = mac[5];

}

/* --- copied verbatim from source/apps/motion/wifi_motion.c --- */
static queue_t *get_csi_session_queue()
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

static csi_session_t* csi_get_session(bool create, int csi_session_number) {
    csi_session_t *csi = NULL;
    int count = 0, i = 0;
    queue_t *csi_queue = get_csi_session_queue();
    char fifo_path[64] = {0};

    count = queue_count(csi_queue);
    for (i = 0; i<count; i++) {
        csi = (csi_session_t *)queue_peek(csi_queue, i);
        if (csi == NULL){
            continue;
        }
        if (csi->csi_sess_number == csi_session_number) {
            return csi;
        }
    }

    if (create == FALSE) {
        return NULL;
    }


    csi = (csi_session_t *) malloc(sizeof(csi_session_t));
    if (csi == NULL) {
        return NULL;
    }

    memset(csi, 0, sizeof(csi_session_t));
    csi->csi_time_interval = MIN_CSI_INTERVAL;
    csi->csi_sess_number = csi_session_number;
    csi->enable = FALSE;
    csi->subscribed = FALSE;
    csi->csi_fd = -1;

    //Create FIFO fr the session.
    snprintf(fifo_path, sizeof(fifo_path), "/tmp/csi_motion_pipe%d", csi_session_number);
    if ((mkfifo(fifo_path, 0777) != 0) && (errno != EEXIST)) {
        wifi_util_error_print(WIFI_APPS, "%s:%d Unable to create FIFO path\n", __func__, __LINE__);
        free(csi);
        return NULL;
    }

    queue_push(csi_queue, csi);
    return csi;
}

void csi_set_client_mac(char *r_mac_list, int csi_session_number)
{
    csi_session_t *csi = NULL;
    int ap_index = -1, mac_ctr = 0;
    int i = 0;
    char *mac_tok=NULL;
    char* rest = NULL;
    char mac_list[MAX_CSI_CLIENTMACLIST_STR] = {0};
    struct timeval t_now = {0};
    wifi_apps_mgr_t *apps_mgr = NULL;
    wifi_app_t *app  = NULL;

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

    if (r_mac_list == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s: mac_list is NULL \n",__func__);
        return;
    }
    app = get_app_by_inst(apps_mgr, wifi_app_inst_motion);
    if (app == NULL) {
        wifi_util_dbg_print(WIFI_APPS,"%s:%d NULL Pointer \n", __func__, __LINE__);
        return;
    }

    csi = csi_get_session(FALSE, csi_session_number);
    if (!csi) {
        wifi_util_error_print(WIFI_APPS, "%s: csi session not present \n",__func__);
        return;
    }
    if (csi->no_of_mac > 0) {
        wifi_util_info_print(WIFI_APPS, "%s: Mac already configured %d\n",__func__, csi->no_of_mac);
        csi_disable_client(csi);
        for(i = 0; i<csi->no_of_mac; i++) {
            csi->mac_is_connected[i] = FALSE;
            /* ---------- start fix 1: the reset loop cleared ap_index[mac_ctr] (always entry 0, mac_ctr is still 0 here) instead of ap_index[i], so the old AP numbers of entries 1.. stayed ---------- */
            csi->ap_index[i] = -1;
            /* ---------- end fix 1 */
            memset(&csi->mac_list[i], 0, sizeof(mac_addr_t));
        }
        csi->no_of_mac = 0;
    }

    snprintf(mac_list, MAX_CSI_CLIENTMACLIST_STR, "%s", r_mac_list);
    rest = mac_list;
    if (strlen(mac_list) > 0)  {
        gettimeofday(&t_now, NULL);
        while ((mac_tok = strtok_r(rest, ",", &rest))) {

            /* ---------- start fix 2: more than MAX_CSI_CLIENTS_PER_SESSION tokens indexed csi->mac_list[] / ap_index[] / mac_is_connected[] / last_publish_time[] past their 50 entries (no_of_mac grew past 50 too) -> stop at the array size ---------- */
            if (mac_ctr >= MAX_CSI_CLIENTS_PER_SESSION) {
                wifi_util_error_print(WIFI_APPS, "%s:%d: more than %d clients, ignoring the rest\n", __func__, __LINE__, MAX_CSI_CLIENTS_PER_SESSION);
                break;
            }
            /* ---------- end fix 2 */
            wifi_util_dbg_print(WIFI_APPS, "%s: Mac %s\n",__func__, mac_tok);
            str_to_mac_bytes(mac_tok,(unsigned char*)&csi->mac_list[mac_ctr]);
            csi->no_of_mac++;
            ap_index= getApIndexfromClientMac((char *)&csi->mac_list[mac_ctr]);
            if (ap_index >= 0) {
                csi->ap_index[mac_ctr] = ap_index;
                csi->mac_is_connected[mac_ctr] = TRUE;
                if (csi->enable && csi->subscribed) {
                    wifi_util_info_print(WIFI_APPS, "%s: Enabling csi collection for Mac %s\n",__func__, mac_tok);
                    wifi_app_t *csi_app = app->data.u.motion.csi_app;
                    if (csi_app != NULL) {
                        csi_app->data.u.csi.csi_fns.csi_start_fn((void *)csi_app, ap_index, csi->mac_list[mac_ctr], wifi_app_inst_motion);
                    }
                }
            } else {
                wifi_util_info_print(WIFI_APPS, "%s: Not Enabling csi collection for Mac %s\n",__func__, mac_tok);
                csi->ap_index[mac_ctr] = -1;
                csi->mac_is_connected[mac_ctr] = FALSE;
            }
            mac_ctr++;
        }
        for (i = 0; i<csi->no_of_mac; i++) {
            memcpy(&csi->last_publish_time[i], &t_now, sizeof(struct timeval));
        }
    }
    wifi_util_info_print(WIFI_APPS, "%s: Total mac's present -  %d %s\n",__func__, csi->no_of_mac, r_mac_list);
}

extern "C" void mcm_call(char *list, int session) { csi_set_client_mac(list, session); }
