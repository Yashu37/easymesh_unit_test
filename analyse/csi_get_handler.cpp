/*
 * HANDLER: csi_get_handler
 *
 * Function copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c.  No fixes.
 * Local arrays: parameter[200] <- sscanf "%199s" (bounded, library write, guarded by ASan's sscanf interceptor); tmp_cli_list[128] <- strncat(tmp_cli_list,
 * mac_str, strlen(tmp_cli_list)-1) / strncat(.., ",", ..) per client; mac_str[18] <- snprintf(mac_str, sizeof(mac_str), "%02x...").
 * Redirects: snprintf() (size 18) -> runner slot of the same size; strncat() on tmp_cli_list -> the same append done inside a runner slot of the SAME size
 * (128), copied back; the RUNNER poisons both slots past their sizes, the raw_data_t / user data stand-ins and the queue.
 * Scaffolding (not the function under test): get_csi_data_queue(), queue_count/queue_peek, malloc counter / failure, print macros.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "mcg.h"

#define WIFI_APPS 0
#define MAX_EVENT_NAME_SIZE 200
static void mcg_print(int m, const char *fmt, ...) { char sc[1024]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mcg_print
#define wifi_util_error_print mcg_print

static unsigned int queue_count(queue_t *q) { return q->n; }
static void *queue_peek(queue_t *q, unsigned int i) { return i < (unsigned)q->n ? q->items[i] : NULL; }
static queue_t *get_csi_data_queue(void) { return mcg_queue_null ? NULL : &mcg_queue; }
static void *mcg_malloc(size_t n) { if (mcg_malloc_fail) return NULL; mcg_allocs++; return malloc(n); }
#define malloc mcg_malloc

static int mcg_snprintf(char *out, size_t sz, const char *fmt, ...)
{
    if (sz != MCG_MAC_SZ) { va_list a; int r; va_start(a, fmt); r = vsnprintf(out, sz, fmt, a); va_end(a); return r; }
    int r; va_list ap;
    memset(mcg_mac_slot, 0, sz);
    va_start(ap, fmt); r = vsnprintf(mcg_mac_slot, sz, fmt, ap); va_end(ap);
    memcpy(out, mcg_mac_slot, sz);
    return r;
}
#define snprintf(o, n, ...) mcg_snprintf((o), (n), __VA_ARGS__)
/* append inside a slot of the same size as tmp_cli_list (the only destination of strncat in this function) */
static char *mcg_strncat(char *d, const char *s, size_t n)
{
    memcpy(mcg_tmp_slot, d, MCG_TMP_SZ);
    strncat(mcg_tmp_slot, s, n);
    memcpy(d, mcg_tmp_slot, MCG_TMP_SZ);
    return d;
}
#define strncat(d, s, n) mcg_strncat((d), (s), (n))

/* --- copied verbatim from source/apps/motion/wifi_motion.c --- */
bus_error_t csi_get_handler(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    bus_error_t status = bus_error_success;
    char const* name = event_name;
    unsigned int idx = 0;
    int ret;
    char parameter[MAX_EVENT_NAME_SIZE];
    unsigned int itr, count, qcount;
    csi_data_t *csi_data =  NULL;
    queue_t *csi_data_queue = get_csi_data_queue();

    if (!name) {
        wifi_util_dbg_print(WIFI_APPS, "%s(): invalid property name : %s \n", __FUNCTION__, name);
        return bus_error_invalid_input;
    }

    if (csi_data_queue == NULL) {
        wifi_util_error_print(WIFI_APPS,"%s:%d queue pointer is NULL\n", __func__, __LINE__);
        return bus_error_general;
    }

    wifi_util_dbg_print(WIFI_APPS, "%s(): %s\n", __FUNCTION__, name);
    if (strcmp(name, "Device.WiFi.X_RDK_CSINumberOfEntries") == 0) {
        count = queue_count(csi_data_queue);

        p_data->data_type = bus_data_type_uint32;
        p_data->raw_data.u32 = (uint32_t) count;

        return status;
    }

    ret = sscanf(name, "Device.WiFi.X_RDK_CSI.%4d.%199s", &idx, parameter);
    if (ret==2) {
        qcount = queue_count(csi_data_queue);
        for (itr=0; itr<qcount; itr++) {
            csi_data = (csi_data_t *)queue_peek(csi_data_queue, itr);
            if ((csi_data != NULL) && (csi_data->csi_session_num == idx)) {
                break;
            }
        }

        if ((csi_data == NULL) || (itr >= qcount)) {
            wifi_util_error_print(WIFI_APPS,"%s:%d Could not find entry\n", __func__, __LINE__);
            return bus_error_general;
        }

        if (strcmp(parameter, "ClientMaclist") == 0) {
            char tmp_cli_list[128];
            mac_addr_str_t mac_str;
            memset(tmp_cli_list, 0, sizeof(tmp_cli_list));
            if (csi_data->csi_client_count > 0) {
                for (itr=0; itr<csi_data->csi_client_count; itr++) {
                    snprintf(mac_str, sizeof(mac_str), "%02x%02x%02x%02x%02x%02x",
                            csi_data->csi_client_list[itr][0], csi_data->csi_client_list[itr][1],
                            csi_data->csi_client_list[itr][2], csi_data->csi_client_list[itr][3],
                            csi_data->csi_client_list[itr][4], csi_data->csi_client_list[itr][5]);
                    strncat(tmp_cli_list, mac_str, strlen(tmp_cli_list)-1);
                    strncat(tmp_cli_list, ",", strlen(tmp_cli_list)-1);
                }
                int len  = strlen(tmp_cli_list);
                tmp_cli_list[len-1] = '\0';
            }

            uint32_t str_len = strlen(tmp_cli_list) + 1;
            p_data->data_type = bus_data_type_string;
            p_data->raw_data.bytes = malloc(str_len);
            if (p_data->raw_data.bytes == NULL) {
                wifi_util_error_print(WIFI_APPS,"%s:%d memory allocation is failed:%d\r\n",__func__,
                    __LINE__, str_len);
                return bus_error_out_of_resources;
            }
            strncpy((char *)p_data->raw_data.bytes, tmp_cli_list, str_len);
            p_data->raw_data_len = str_len;
            return status;
        } else if (strcmp(parameter, "Enable") == 0) {
            p_data->data_type = bus_data_type_boolean;
            p_data->raw_data.b = csi_data->enabled;
            return status;
        }
    }

    return bus_error_invalid_input;
}

extern "C" int mcg_call(char *name, raw_data_t *p, bus_user_data_t *u) { return (int)csi_get_handler(name, p, u); }
