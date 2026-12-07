/*
 * HANDLER: csi_set_handler
 *
 * csi_set_handler and update_csi_local_queue_from_motion_queue are copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c except the marked fix blocks (start fix N / end fix N).  str_to_mac_bytes is copied VERBATIM
 * from source/utils/wifi_util.c.  Local arrays: parameter[200] <- sscanf "%199s"; unique_mac_list[5] / csi_client_list[5] (MAX_NUM_CSI_CLIENTS) filled by memcpy per client;
 * l_client_list[5] <- str_to_mac_bytes(str, l_client_list[itr]) once per comma-separated token (itr incremented AFTER the write, the "too big" check comes after it).
 * Arrays are internal (auto-guarded by ASan stack redzones).  The RUNNER poisons the caller-owned inputs: the event name buffer and the ClientMaclist string buffer (past their NULs),
 * the raw_data_t and user data stand-ins (past their sizes).  Scaffolding: array queue (collection.c semantics), get_csi_data_queue(), push_csi_data_dml_to_ctrl_queue()
 * (records the pushed queue), counters for create / destroy, print macros.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "mcx.h"

#define WIFI_APPS 0
#define MAX_EVENT_NAME_SIZE 200
#define WIFI_CTRL 0
#define WIFI_WEBCONFIG 0
#define MIN_MAC_LEN 12
#define __FUNCTION__ __func__
static void mcx_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mcx_print
#define wifi_util_info_print  mcx_print
#define wifi_util_error_print mcx_print

static queue_t *queue_create(void) { mcx_creates++; return (queue_t *)calloc(1, sizeof(queue_t)); }
static unsigned int queue_count(queue_t *q) { return q == NULL ? 0 : q->n; }
static void *queue_peek(queue_t *q, unsigned int i) { return i < queue_count(q) ? q->items[i] : NULL; }
static signed char queue_push(queue_t *q, void *d) { for (int k = q->n; k > 0; k--) q->items[k] = q->items[k - 1]; q->items[0] = d; q->n++; return 0; }
static void queue_destroy(queue_t *q) { mcx_destroys++; for (int i = 0; i < q->n; i++) if (q->items[i]) free(q->items[i]); free(q); }
static queue_t *get_csi_data_queue(void) { return mcx_mq_null ? NULL : &mcx_motion_queue; }
static int push_csi_data_dml_to_ctrl_queue(queue_t *q)
{
    mcx_pushes++; mcx_push_n = q->n;
    for (int i = 0; i < q->n && i < 16; i++) memcpy(&mcx_push_snap[i], q->items[i], sizeof(csi_data_t));
    return 0;
}

/* --- copied verbatim from source/utils/wifi_util.c --- */
static void str_to_mac_bytes (char *key, mac_addr_t bmac) {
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
static queue_t *update_csi_local_queue_from_motion_queue()
{
    csi_data_t *tmp_csi_data;
    unsigned int itr;
    queue_t *local_csi_queue;

    queue_t *csi_queue = get_csi_data_queue();

    if (csi_queue == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s %d: mgr csi queue is NULL\n", __FUNCTION__, __LINE__);
        return NULL;
    }

    local_csi_queue = queue_create();
    if (local_csi_queue == NULL) {
        wifi_util_error_print(WIFI_APPS, "%s %d: csi queue create failed\n", __FUNCTION__, __LINE__);
        return NULL;
    }


    //update the local queue from app csi queue
    for (itr=0; itr<queue_count(csi_queue); itr++) {
        tmp_csi_data = (csi_data_t *)queue_peek(csi_queue, itr);
        if (tmp_csi_data != NULL) {
            csi_data_t *to_queue = (csi_data_t *)malloc(sizeof(csi_data_t));
            if (to_queue == NULL) {
                wifi_util_error_print(WIFI_APPS, "%s %d: malloc failed for itr : %d\n", __FUNCTION__, __LINE__, itr);
                queue_destroy(local_csi_queue);
                return NULL;
            }
            memcpy(to_queue, tmp_csi_data, sizeof(csi_data_t));
            queue_push(local_csi_queue, to_queue);
        }
    }


    return local_csi_queue;
}

bus_error_t csi_set_handler(char *event_name, raw_data_t *p_data, bus_user_data_t *user_data)
{
    (void)user_data;
    char const* name = event_name;
    unsigned int idx = 0;
    int ret, apply = false;
    char parameter[MAX_EVENT_NAME_SIZE];
    unsigned int itr, i, j, k, qcount, num_unique_mac=0;
    csi_data_t *csi_data =  NULL, *tmp_csi_data;
    mac_address_t unique_mac_list[MAX_NUM_CSI_CLIENTS];
    bool found = false;
    unsigned int csi_client_count;
    mac_address_t csi_client_list[MAX_NUM_CSI_CLIENTS];

    if (!name) {
        wifi_util_error_print(WIFI_APPS, "%s %d: invalid bus property name %s\n", __FUNCTION__, __LINE__, name);
        return bus_error_invalid_input;
    }
    wifi_util_dbg_print(WIFI_APPS, "%s(): %s\n", __FUNCTION__, name);

    queue_t *local_csi_queue = NULL;

    local_csi_queue = update_csi_local_queue_from_motion_queue();
    if (local_csi_queue == NULL) {
        wifi_util_error_print(WIFI_APPS,"%s:%d update csi Queue from mgr Queue failed\n", __func__, __LINE__);
        return bus_error_general;
    }

    ret = sscanf(name, "Device.WiFi.X_RDK_CSI.%4d.%199s", &idx, parameter);
    if (ret==2) {
        qcount = queue_count(local_csi_queue);
        for (itr=0; itr<qcount; itr++) {
            csi_data = (csi_data_t *)queue_peek(local_csi_queue, itr);
            if ((csi_data != NULL) && (csi_data->csi_session_num == idx)) {
                break;
            }
        }

        /* ---------- start fix 1: when no session matched idx the loop ends with csi_data = the last entry it looked at (not NULL), so a set on a missing session modified another session -> also test itr >= qcount (as csi_get_handler does) ---------- */
        if ((csi_data == NULL) || (itr >= qcount)) {
        /* ---------- end fix 1 */
            wifi_util_error_print(WIFI_APPS,"%s:%d Could not find entry\n", __func__, __LINE__);
            queue_destroy(local_csi_queue);
            return bus_error_general;
        }
        if (strcmp(parameter, "ClientMaclist") == 0) {
            char *pTmp = NULL;

            if (p_data->data_type != bus_data_type_string) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d-%s bus wrong data_type:%02x\n", __func__, __LINE__, name, p_data->data_type);
                queue_destroy(local_csi_queue);
                return bus_error_invalid_input;
            }

            pTmp = (char *)p_data->raw_data.bytes;

            if (pTmp == NULL) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d-%s wrong bus data:%02x\n", __func__, __LINE__, name, p_data->data_type);
                queue_destroy(local_csi_queue);
                return bus_error_invalid_input;
            } else {
                char *str, *cptr, *str_dup;
                mac_address_t l_client_list[MAX_NUM_CSI_CLIENTS];
                memset(l_client_list, 0, MAX_NUM_CSI_CLIENTS*sizeof(mac_address_t));

                str_dup = strdup(pTmp);
                if (str_dup == NULL) {
                    wifi_util_error_print(WIFI_APPS,"%s:%d strdup failed\n", __func__, __LINE__);
                    queue_destroy(local_csi_queue);
                    return bus_error_general;
                }
                itr = 0;
                str = strtok_r(str_dup, ",", &cptr);
                while (str != NULL) {
                    /* ---------- start fix 2: the 6th token was written to l_client_list[5] (past the 5 entries) before the "client list is big" check below ran -> check the bound before the write ---------- */
                    if (itr >= MAX_NUM_CSI_CLIENTS) {
                        wifi_util_error_print(WIFI_APPS,"%s:%d client list is big %d\n", __func__, __LINE__, itr + 1);
                        free(str_dup);
                        queue_destroy(local_csi_queue);
                        return bus_error_general;
                    }
                    /* ---------- end fix 2 */
                    str_to_mac_bytes(str, l_client_list[itr]);
                    str = strtok_r(NULL, ",", &cptr);
                    itr++;
                    if (itr > MAX_NUM_CSI_CLIENTS) {
                        wifi_util_error_print(WIFI_APPS,"%s:%d client list is big %d\n", __func__, __LINE__, itr);
                        if (str_dup) {
                            free(str_dup);
                        }
                        queue_destroy(local_csi_queue);
                        return bus_error_general;
                    }
                }
                if (memcmp(csi_data->csi_client_list, l_client_list,  MAX_NUM_CSI_CLIENTS*sizeof(mac_address_t)) != 0) {
                    //check new configuration did not exceed the max number of csi clients
                    num_unique_mac = 0;
                    for (i=0; i<qcount; i++) {
                        tmp_csi_data = (csi_data_t *)queue_peek(local_csi_queue, i);
                        if ((tmp_csi_data != NULL) && (tmp_csi_data->enabled)) {
                            if (tmp_csi_data->csi_session_num == csi_data->csi_session_num) {
                                csi_client_count = itr;
                                memcpy(csi_client_list, l_client_list,  MAX_NUM_CSI_CLIENTS*sizeof(mac_address_t));
                            } else {
                                csi_client_count = tmp_csi_data->csi_client_count;
                                memcpy(csi_client_list, tmp_csi_data->csi_client_list,  MAX_NUM_CSI_CLIENTS*sizeof(mac_address_t));
                            }
                            for (j=0; j < csi_client_count; j++) {
                                found  = false;
                                for (k=0; k < num_unique_mac; k++) {
                                    if (memcmp(csi_client_list[j], unique_mac_list[k], sizeof(mac_address_t)) == 0) {
                                        found  = true;
                                        break;
                                    }
                                }
                                if (!found) {
                                    num_unique_mac++;
                                    if (num_unique_mac > MAX_NUM_CSI_CLIENTS) {
                                        wifi_util_error_print(WIFI_APPS, "%s %d MAX_NUM_CSI_CLIENTS reached\n", __func__, __LINE__);
                                        if (str_dup) {
                                            free(str_dup);
                                        }
                                        queue_destroy(local_csi_queue);
                                        return bus_error_general;
                                    } else {
                                        memcpy(unique_mac_list[num_unique_mac-1], csi_client_list[j], sizeof(mac_address_t));
                                    }
                                }
                            }
                        }
                    }

                    memcpy(csi_data->csi_client_list, l_client_list,  MAX_NUM_CSI_CLIENTS*sizeof(mac_address_t));
                    csi_data->csi_client_count = itr;
                    apply = true;
                } else {
                    wifi_util_error_print(WIFI_APPS,"%s:%d config not change\n", __func__, __LINE__);
                }
                if (str_dup) {
                    free(str_dup);
                }
            }
        } else if (strcmp(parameter, "Enable") == 0) {
            bool enabled;

            if (p_data->data_type != bus_data_type_boolean) {
                wifi_util_error_print(WIFI_CTRL,"%s:%d '%s' wrong bus data_type:%02x\n",
                   __func__, __LINE__, name, p_data->data_type);
                queue_destroy(local_csi_queue);
                return bus_error_invalid_input;
            } else {
                enabled = p_data->raw_data.b;
                if (enabled != csi_data->enabled) {
                    //check new configuration did not exceed the max number of csi clients
                    num_unique_mac = 0;
                    if (enabled == true) {
                        for (i=0; i<qcount; i++) {
                            tmp_csi_data = (csi_data_t *)queue_peek(local_csi_queue, i);
                            if (tmp_csi_data != NULL) {
                                if (tmp_csi_data->csi_session_num != csi_data->csi_session_num) {
                                    if (tmp_csi_data->enabled == false) {
                                        continue;
                                    }
                                }
                                for (j=0; j < tmp_csi_data->csi_client_count; j++) {
                                    found  = false;
                                    for (k=0; k < num_unique_mac; k++) {
                                        if (memcmp(tmp_csi_data->csi_client_list[j], unique_mac_list[k], sizeof(mac_address_t)) == 0) {
                                            found  = true;
                                            break;
                                        }
                                    }
                                    if (!found) {
                                        num_unique_mac++;
                                        if (num_unique_mac > MAX_NUM_CSI_CLIENTS) {
                                            wifi_util_error_print(WIFI_APPS,"%s %d MAX_NUM_CSI_CLIENTS reached\n", __func__, __LINE__);
                                            queue_destroy(local_csi_queue);
                                            return bus_error_general;
                                        } else {
                                            memcpy(unique_mac_list[num_unique_mac-1], tmp_csi_data->csi_client_list[j], sizeof(mac_address_t));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    csi_data->enabled = enabled;
                    apply = true;
                }
            }
        }
        if (apply) {
            push_csi_data_dml_to_ctrl_queue(local_csi_queue);
        }
        queue_destroy(local_csi_queue);
        return bus_error_success;
    }
    queue_destroy(local_csi_queue);
    return bus_error_invalid_input;
}

extern "C" int mcx_call(char *name, raw_data_t *p, bus_user_data_t *u) { return (int)csi_set_handler(name, p, u); }
