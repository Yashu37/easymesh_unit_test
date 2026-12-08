/*
 * HANDLER: do_pipe_publish
 *
 * do_pipe_publish is copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c (no fixes).  Local array: fifo_path[64] filled by sprintf("/tmp/csi_motion_pipe%d", csi->csi_sess_number).
 * The array is redirected: "#define sprintf" writes into a runner slot of the SAME size (64) and the RUNNER poisons its tail, so any write past 64 bytes is caught.  The caller-owned
 * buffer is poisoned after len bytes by the runner (the write() stand-in copies len bytes out of it).  open()/write() are recorder stand-ins returning configured values.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include "mdp.h"

#define WIFI_APPS 0
#define RETURN_OK 0
#define RETURN_ERR -1
#define __FUNCTION__ __func__
static void mdp_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mdp_print
#define wifi_util_info_print  mdp_print
#define wifi_util_error_print mdp_print

static int mdp_sprintf(char *dst, const char *fmt, ...)
{
    va_list ap; va_start(ap, fmt); int r = vsprintf(mdp_slot, fmt, ap); va_end(ap);
    (void)dst; return r;
}
static int mdp_open(const char *path, int flags) { mdp_opens++; (void)path; snprintf(mdp_open_path, sizeof(mdp_open_path), "%s", mdp_slot); (void)flags; /* the slot stands in for fifo_path (sprintf is redirected) */ if (mdp_open_ret < 0) errno = ENXIO; return mdp_open_ret; }
static ssize_t mdp_write(int fd, const void *b, size_t n) { mdp_writes++; mdp_wfd = fd; mdp_wlen = (int)n; if (n) { char *t = (char *)malloc(n); memcpy(t, b, n); free(t); } if (mdp_write_ret < 0) errno = EPIPE; return mdp_write_ret; }
#define sprintf mdp_sprintf
#define open    mdp_open
#define write   mdp_write

int do_pipe_publish(char *buffer, size_t len, csi_session_t *csi)
{
    char fifo_path[64] = {0};

    if (csi == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s:%d NULL Pointer\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    if (csi->csi_fd < 0) {
        sprintf(fifo_path, "/tmp/csi_motion_pipe%d", csi->csi_sess_number);
        csi->csi_fd = open(fifo_path, O_WRONLY);
        if (csi->csi_fd < 0) {
            wifi_util_error_print(WIFI_APPS, "%s(): Failed to open pipe reason %s\n", __func__, strerror(errno));
            return RETURN_ERR;
        }
    }
    if (csi->csi_fd > 0)
    {
        if ((write(csi->csi_fd, buffer, len) < 0)) {
            wifi_util_dbg_print(WIFI_APPS, "%s:%d Messed up write error is %s\n", __func__, __LINE__, strerror(errno));
            return RETURN_ERR;
        }
    }
    return RETURN_OK;

}

extern "C" int mdp_call(char *buffer, size_t len, csi_session_t *csi) { return do_pipe_publish(buffer, len, csi); }
