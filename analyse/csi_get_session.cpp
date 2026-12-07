/*
 * HANDLER: csi_get_session
 *
 * csi_get_session and get_csi_session_queue are copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c (only "static" is kept on csi_get_session; mcs_call()
 * exposes it) except the marked fix blocks (start fix N / end fix N).  Local array: fifo_path[64] <- snprintf(fifo_path, sizeof(fifo_path), "/tmp/csi_motion_pipe%d", n) (at most 32 characters, bounded).
 * Redirect: snprintf() -> mcs_snprintf(): real vsnprintf into a runner slot of the SAME size (64), copied back; the RUNNER poisons the slot past 64 and the ctrl /
 * app stand-ins.  Scaffolding: queue_count / queue_peek / queue_push (same semantics as source/utils/collection.c), get_wifictrl_obj, get_app_by_inst, malloc /
 * free / mkfifo recorders, print macros.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <sys/stat.h>
#include "mcs.h"

#define WIFI_APPS 0
#define TRUE  true
#define FALSE false
#define wifi_app_inst_motion 7
static void mcs_print(int m, const char *fmt, ...) { char sc[1024]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mcs_print
#define wifi_util_error_print mcs_print

typedef struct { void *dummy; } wifi_apps_mgr_t;
static unsigned int queue_count(queue_t *q) { return q == NULL ? 0 : q->n; }
static void *queue_peek(queue_t *q, unsigned int i) { return i < queue_count(q) ? q->items[i] : NULL; }
static signed char queue_push(queue_t *q, void *d)
{
    mcs_pushes++;
    if (mcs_push_fail) return -1;
    for (int k = q->n; k > 0; k--) q->items[k] = q->items[k - 1];      /* q-> dereference: a NULL queue crashes here, like q->head in collection.c */
    q->items[0] = d; q->n++;
    return 0;
}
static void *get_wifictrl_obj(void) { return mcs_queue_null == 1 ? NULL : (void *)mcs_ctrl_buf; }
static wifi_app_t *get_app_by_inst(wifi_apps_mgr_t *m, int inst) { (void)m; (void)inst; return mcs_queue_null == 2 ? NULL : (wifi_app_t *)mcs_app_buf; }

static void *mcs_malloc(size_t n) { if (mcs_malloc_fail) return NULL; mcs_mallocs++; mcs_last_malloc = malloc(n); return mcs_last_malloc; }
static void mcs_free(void *p) { if (p) mcs_frees++; free(p); }
static int mcs_mkfifo(const char *p, mode_t m)
{
    mcs_mkfifos++; mcs_mkfifo_mode_arg = (int)m; snprintf(mcs_mkfifo_path, sizeof(mcs_mkfifo_path), "%.63s", p);
    if (mcs_mkfifo_mode == 0) return 0;
    errno = (mcs_mkfifo_mode == 1) ? EEXIST : EACCES;
    return -1;
}
#define malloc  mcs_malloc
#define free    mcs_free
static int mcs_unlink(const char *p) { mcs_unlinks++; snprintf(mcs_unlink_path, sizeof(mcs_unlink_path), "%.63s", p); return 0; }
#define mkfifo  mcs_mkfifo
#define unlink  mcs_unlink

static int mcs_snprintf(char *out, size_t sz, const char *fmt, ...)
{
    if (sz != MCS_SLOT_SZ) { va_list a; int r; va_start(a, fmt); r = vsnprintf(out, sz, fmt, a); va_end(a); return r; }
    int r; va_list ap;
    memset(mcs_slot, 0, sz);
    va_start(ap, fmt); r = vsnprintf(mcs_slot, sz, fmt, ap); va_end(ap);
    memcpy(out, mcs_slot, sz);
    return r;
}
#define snprintf(o, n, ...) mcs_snprintf((o), (n), __VA_ARGS__)

/* --- copied verbatim from source/apps/motion/wifi_motion.c --- */
static queue_t *get_csi_session_queue()   /* "static" added so the verbatim copies in the csi_* harnesses link together */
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


    /* ---------- start fix 1: no session queue (ctrl / app / queue pointer missing) -> the session could never be queued; return before allocating it and creating the fifo, queue_push() dereferences the queue ---------- */
    if (csi_queue == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s:%d NULL session queue, unable to create session %d\n", __func__, __LINE__, csi_session_number);
        return NULL;
    }
    /* ---------- end fix 1 */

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
    /* ---------- start fix 3: remember whether this call created the fifo (a pre-existing one accepted via EEXIST must survive a rollback) ---------- */
    int mkfifo_rc = mkfifo(fifo_path, 0777);
    if ((mkfifo_rc != 0) && (errno != EEXIST)) {
    /* ---------- end fix 3 */
        wifi_util_error_print(WIFI_APPS, "%s:%d Unable to create FIFO path\n", __func__, __LINE__);
        free(csi);
        return NULL;
    }

    /* ---------- start fix 2: a failed queue_push() left the session allocated and returned but not on the queue (leak, later lookups never find it) -> free it and fail ---------- */
    if (queue_push(csi_queue, csi) != 0) {
        wifi_util_error_print(WIFI_APPS, "%s:%d Unable to queue session %d\n", __func__, __LINE__, csi_session_number);
        /* ---------- start fix 3 */
        if (mkfifo_rc == 0) {
            unlink(fifo_path);
        }
        /* ---------- end fix 3 */
        free(csi);
        return NULL;
    }
    /* ---------- end fix 2 */
    return csi;
}

extern "C" csi_session_t *mcs_call(bool create, int num) { return csi_get_session(create, num); }
