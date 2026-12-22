/*
 * HANDLER: eventHandler
 *
 * eventHandler is copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c except the marked fix blocks (start fix N / end fix N), get_formatted_time verbatim from source/utils/wifi_util.c.  Local array: tmp[128], filled by
 * get_formatted_time (snprintf of 128) and passed to write_to_file; it is an auto array guarded by ASan stack redzones.  The RUNNER poisons the caller-owned inputs: the event name buffer past
 * its NUL and the autoPublish slot past the bool.  Scaffolding: the csi session table lookup, recorders for csi_set_interval / csi_enable_subscription (call order and arguments) and
 * write_to_file (formatted line).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <time.h>
#include <sys/time.h>
#include "mev.h"

#define WIFI_APPS 0
#define TRUE true
#define FALSE false
#define MAX_CSI_INTERVAL 30000
#define MIN_CSI_INTERVAL 100
#define __FUNCTION__ __func__
static void mev_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mev_print
#define wifi_util_info_print  mev_print
#define wifi_util_error_print mev_print
static const char *wifi_log = "/rdklogs/logs/WiFilog.txt.0";
static void write_to_file(const char *f, const char *fmt, ...) { va_list ap; (void)f; va_start(ap, fmt); vsnprintf(mev_log, sizeof(mev_log), fmt, ap); va_end(ap); }
static void csi_set_interval(int interval, int sess) { if (mev_ncalls < 8) { mev_calls[mev_ncalls] = 'I'; mev_call_a[mev_ncalls] = interval; mev_call_b[mev_ncalls++] = sess; } }
static void csi_enable_subscription(bool sub, int sess) { if (mev_ncalls < 8) { mev_calls[mev_ncalls] = 'E'; mev_call_a[mev_ncalls] = sub; mev_call_b[mev_ncalls++] = sess; } }
static csi_session_t *get_csi_session_from_session_num(int n) { for (int i = 0; i < MEV_MAXS; i++) if (mev_sess[i] && mev_sess[i]->csi_sess_number == n) return mev_sess[i]; return NULL; }

/* --- copied verbatim from source/utils/wifi_util.c --- */
static char *get_formatted_time(char *time)
{
    struct tm *tm_info;
    struct timeval tv_now;
    char tmp[128];

    gettimeofday(&tv_now, NULL);
    tm_info = (struct tm *)localtime(&tv_now.tv_sec);

    strftime(tmp, 128, "%y%m%d-%T", tm_info);

    snprintf(time, 128, "%s.%06lld", tmp, (long long)tv_now.tv_usec);
    return time;
}

/* --- copied verbatim from source/apps/motion/wifi_motion.c --- */
bus_error_t eventHandler(char *eventName, bus_event_sub_action_t action, int32_t interval, bool* autoPublish)
{
    char tmp[128] = {0};

    int idx = -1;

    /* ---------- start fix 1: eventName and autoPublish are dereferenced (sscanf / *autoPublish) without a NULL check ---------- */
    if ((eventName == NULL) || (autoPublish == NULL)) {
        wifi_util_error_print(WIFI_APPS, "%s:%d NULL Pointer\n", __func__, __LINE__);
        return bus_error_invalid_input;
    }
    /* ---------- end fix 1 */
    *autoPublish = false;
    wifi_util_dbg_print(WIFI_APPS,"%s:%d eventHandler called: action=%s\n eventName=%s autoPublish:%d\n",
            __func__, __LINE__, action == bus_event_action_subscribe ? "subscribe" : "unsubscribe",
            eventName, *autoPublish);

    /* ---------- start fix 2: a name without a session index left idx = -1 and the handler went on as session -1 (created it and reported success) -> reject it ---------- */
    /* ---------- start fix 4: the assignment count alone accepted (and %d wraps an out-of-range index to another session: 4294967297 -> 1) "X_RDK_CSI.-1.data", "X_RDK_CSI.1", "X_RDK_CSI.1.other" (all return 1): require the whole ".data" suffix, no trailing characters and a positive index ---------- */
    const char *csi_prefix = "Device.WiFi.X_RDK_CSI.";
    size_t csi_prefix_len = strlen(csi_prefix);
    char *idx_end = NULL;
    long idx_val = 0;
    bool valid_name = false;

    if ((strncmp(eventName, csi_prefix, csi_prefix_len) == 0) && isdigit((unsigned char)eventName[csi_prefix_len])) {
        errno = 0;
        idx_val = strtol(eventName + csi_prefix_len, &idx_end, 10);
        valid_name = (errno != ERANGE) && (idx_val >= 1) && (idx_val <= INT_MAX) && (strcmp(idx_end, ".data") == 0);
    }
    if (!valid_name) {
        wifi_util_error_print(WIFI_APPS, "%s:%d invalid event name %s\n", __func__, __LINE__, eventName);
        return bus_error_invalid_input;
    }
    idx = (int)idx_val;
    /* ---------- end fix 4 */
    /* ---------- end fix 2 */
    int csi_session = idx;
    csi_session_t *csi_data = (csi_session_t *)get_csi_session_from_session_num(idx);
    if (csi_data == NULL) {
        if (action == bus_event_action_subscribe) {
            /* ---------- start fix 3: a subscribe on a session that does not exist yet skipped the MIN/MAX_CSI_INTERVAL check applied to existing sessions ---------- */
            if (interval > MAX_CSI_INTERVAL || interval < MIN_CSI_INTERVAL) {
                memset(tmp, 0, sizeof(tmp));
                get_formatted_time(tmp);
                write_to_file(wifi_log,  "%s WiFi_CSI_SubscriptionFailed %d\n", tmp,csi_session);
                return bus_error_general;
            }
            /* ---------- end fix 3 */
            wifi_util_dbg_print(WIFI_APPS, "WiFi_Motion_SubscriptionStarted %d\n", csi_session);
            memset(tmp, 0, sizeof(tmp));
            get_formatted_time(tmp);
            write_to_file(wifi_log,  "%s WiFi_CSI_SubscriptionStarted %d\n", tmp,csi_session);

            csi_set_interval(interval, csi_session);
            csi_enable_subscription(TRUE, csi_session);
            wifi_util_dbg_print(WIFI_APPS, "Exit %s: Event %s\n", __FUNCTION__, eventName);
            return bus_error_success;
        }
    }
    if (action == bus_event_action_subscribe) {
        /* TODO: interval needs to be multiple of WifiMonitor basic interval */
        if (interval > MAX_CSI_INTERVAL || interval < MIN_CSI_INTERVAL
                ||  csi_data->subscribed == TRUE) {
            //telemetry
            printf("WiFi_Motion_SubscriptionFailed %d\n", csi_session);
            memset(tmp, 0, sizeof(tmp));
            get_formatted_time(tmp);
            wifi_util_dbg_print(WIFI_APPS, "WiFi_Motion_SubscriptionFailed %d\n", csi_session);
            write_to_file(wifi_log,  "%s WiFi_CSI_SubscriptionFailed %d\n", tmp,csi_session);
            wifi_util_dbg_print(WIFI_APPS, "Exit %s: Event %s\n", __FUNCTION__, eventName);
            return bus_error_general;
        }
        wifi_util_dbg_print(WIFI_APPS, "WiFi_Motion_SubscriptionStarted %d\n", csi_session);
        memset(tmp, 0, sizeof(tmp));
        get_formatted_time(tmp);
        write_to_file(wifi_log,  "%s WiFi_CSI_SubscriptionStarted %d\n", tmp,csi_session);

        csi_set_interval(interval, csi_session);
        csi_enable_subscription(TRUE, csi_session);
        wifi_util_dbg_print(WIFI_APPS, "Exit %s: Event %s\n", __FUNCTION__, eventName);
        return bus_error_success;
    } else {
        wifi_util_dbg_print(WIFI_APPS, "WiFi_Motion_SubscriptionStopped %d\n", csi_session);
        memset(tmp, 0, sizeof(tmp));
        get_formatted_time(tmp);
        write_to_file(wifi_log,  "%s WiFi_CSI_SubscriptionCancelled %d\n", tmp,csi_session);
        csi_enable_subscription(FALSE, csi_session);
        wifi_util_dbg_print(WIFI_APPS, "Exit %s: Event %s\n", __FUNCTION__, eventName);
        return bus_error_success;
    }
}

extern "C" int mev_call(char *name, int action, int interval, bool *ap) { return (int)eventHandler(name, (bus_event_sub_action_t)action, interval, ap); }
