/*
 * HANDLER: pipeSignalHandler
 *
 * pipeSignalHandler is copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c (no fixes).  Local array: fifo_path[64] filled by snprintf(fifo_path, sizeof(fifo_path), ...).  The array is
 * redirected: "#define snprintf" writes into a runner slot of the SAME size (64) and the RUNNER poisons its tail.  close()/unlink() are recorders (unlink gets the slot content, which stands in for
 * fifo_path).  The session queue is an array queue (collection.c semantics) of heap csi_session_t (ASan redzones).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include "mps.h"

#define WIFI_APPS 0
#define __FUNCTION__ __func__
static void mps_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mps_print
#define wifi_util_info_print  mps_print
#define wifi_util_error_print mps_print

static int mps_snprintf(char *dst, size_t n, const char *fmt, ...) { va_list ap; va_start(ap, fmt); int r = vsnprintf(mps_slot, n, fmt, ap); va_end(ap); (void)dst; return r; }
static int mps_close(int fd) { if (mps_nclose < 16) mps_close_fd[mps_nclose] = fd; mps_nclose++; return 0; }
static int mps_unlink(const char *p) { (void)p; if (mps_nunlink < 16) snprintf(mps_unlink_path[mps_nunlink], 64, "%s", mps_slot); mps_nunlink++; return 0; }
#define snprintf mps_snprintf
#define close    mps_close
#define unlink   mps_unlink
static unsigned int queue_count(queue_t *q) { return q == NULL ? 0 : q->n; }
static void *queue_peek(queue_t *q, unsigned int i) { return i < queue_count(q) ? q->items[i] : NULL; }
static queue_t *get_csi_session_queue(void) { return mps_queue_null ? NULL : &mps_queue; }

/* --- copied verbatim from source/apps/motion/wifi_motion.c --- */
static void pipeSignalHandler(int sig)
{
    wifi_util_info_print(WIFI_APPS, "%s:%d Caught SIGPIPE\n", __func__, __LINE__);
    int count = 0;
    int itr = 0;
    char fifo_path[64] = {0};
    csi_session_t *csi = NULL;

    queue_t *csi_queue = get_csi_session_queue();
    if (csi_queue == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s:%d: NULL Pointer Unable to delete session\n", __func__, __LINE__);
        return;
    }
    count = queue_count(csi_queue);
    for(itr=0; itr<count; itr++) {
        csi = (csi_session_t *)queue_peek(csi_queue, itr);
        if (csi ==  NULL) {
            continue;
        }
        snprintf(fifo_path, sizeof(fifo_path), "/tmp/csi_motion_pipe%d", csi->csi_sess_number);
        if (csi->csi_fd > 0) {
            close(csi->csi_fd);
            csi->csi_fd = -1;
            unlink(fifo_path);
        }
    }

}

extern "C" void mps_call(int sig) { pipeSignalHandler(sig); }
