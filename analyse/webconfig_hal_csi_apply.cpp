/*
 * HANDLER: webconfig_hal_csi_apply
 *
 * webconfig_hal_csi_apply is copied VERBATIM from OneWifi source/apps/motion/wifi_motion.c except the marked fix blocks (start fix N / end fix N); to_mac_str verbatim from source/utils/wifi_util.c.  Local arrays: unique_mac_list[5]
 * (guarded by the num_unique_mac > MAX_NUM_CSI_CLIENTS check) and the heap buffer tmp_cli_list (malloc of (19*MAX_NUM_CSI_CLIENTS)+1 = 96 bytes, filled by strcat of "xx:xx:xx:xx:xx:xx," per client
 * up to csi_client_count).  Heap blocks are guarded by ASan redzones (the session blocks are exactly sizeof(csi_data_t)).  The RUNNER poisons the caller-owned decoded data stand-in past its
 * size.  Scaffolding: array queue (collection.c semantics: push at the head, remove shifts), current csi data queue, recorders for csi_del_session / csi_create_session / csi_enable_session /
 * csi_set_client_mac, and a malloc that can be made to fail.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "mwa.h"

#define WIFI_APPS 0
#define WIFI_MGR 0
#define RETURN_OK 0
#define RETURN_ERR -1
#define __FUNCTION__ __func__
static void mwa_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mwa_print
#define wifi_util_info_print  mwa_print
#define wifi_util_error_print mwa_print

static void *mwa_malloc(size_t n) { mwa_mcount++; if (mwa_mfail == mwa_mcount) return NULL; return malloc(n); }
#define malloc mwa_malloc
static unsigned int queue_count(queue_t *q) { return q == NULL ? 0 : q->n; }
static void *queue_peek(queue_t *q, unsigned int i) { return i < queue_count(q) ? q->items[i] : NULL; }
static signed char queue_push(queue_t *q, void *d) { for (int k = q->n; k > 0; k--) q->items[k] = q->items[k - 1]; q->items[0] = d; q->n++; return 0; }
static void *queue_remove(queue_t *q, uint32_t index) { if (index >= queue_count(q)) return NULL; void *d = q->items[index]; for (int k = index; k < q->n - 1; k++) q->items[k] = q->items[k + 1]; q->n--; return d; }
static queue_t *get_csi_data_queue(void) { return mwa_cur_null ? NULL : &mwa_cur_queue; }
static void mwa_rec(const char *fmt, ...) { if (mwa_ncalls < 64) { va_list ap; va_start(ap, fmt); vsnprintf(mwa_calls[mwa_ncalls], 160, fmt, ap); va_end(ap); } mwa_ncalls++; }
static void csi_del_session(int n) { mwa_rec("D%d", n); }
static void csi_create_session(int n) { mwa_rec("C%d", n); }
static void csi_enable_session(bool e, int n) { mwa_rec("E%d:%d", n, (int)e); }
static void csi_set_client_mac(char *l, int n) { mwa_rec("M%d:%s", n, l); }

/* --- copied verbatim from source/utils/wifi_util.c --- */
static char *to_mac_str(mac_address_t mac, mac_addr_str_t key)
{
    snprintf(key, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    return (char *)key;
}

/* --- copied verbatim from source/apps/motion/wifi_motion.c --- */
int webconfig_hal_csi_apply(webconfig_subdoc_decoded_data_t *data)
{
    queue_t *new_config, *current_config;
    /* ---------- start fix 1: data is dereferenced without a NULL check ---------- */
    if (data == NULL) {
        wifi_util_error_print(WIFI_APPS,"%s %d NULL pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }
    /* ---------- end fix 1 */
    new_config = data->csi_data_queue;
    char *tmp_cli_list;
    unsigned int tmp_cli_list_size = (19*MAX_NUM_CSI_CLIENTS)+1;
    unsigned int itr, i, current_config_count, new_config_count, itrj, num_unique_mac=0;
    csi_data_t *current_csi_data = NULL, *new_csi_data;
    bool found = false, data_change = false;
    mac_addr_str_t mac_str;
    mac_address_t unique_mac_list[MAX_NUM_CSI_CLIENTS];
    current_config = get_csi_data_queue();

    if (current_config == NULL) {
        wifi_util_error_print(WIFI_APPS,"%s %d NULL pointer \n", __func__, __LINE__);
        return RETURN_ERR;
    }

    tmp_cli_list = (char *) malloc(tmp_cli_list_size);
    if (tmp_cli_list == NULL) {
        wifi_util_error_print(WIFI_MGR,"%s %d malloc failed\n", __func__, __LINE__);
        return RETURN_ERR;
    }

    //check new configuration did not exceed the max number of csi clients
    wifi_util_dbg_print(WIFI_APPS, "%s - webconfig csi config:%p\r\n", __func__, new_config);
    if (new_config != NULL) {
        /* ---------- start fix 2: csi_client_count was never limited to the 5 entries of csi_client_list (reads past the array in the loops below, and the 96-byte tmp_cli_list overflows from the 6th client) -> reject such a configuration ---------- */
        new_config_count = queue_count(new_config);
        for (itr=0; itr<new_config_count; itr++) {
            new_csi_data = (csi_data_t *)queue_peek(new_config, itr);
            if ((new_csi_data != NULL) && (new_csi_data->csi_client_count > CSI_CLIENT_PER_SESSION)) {
                wifi_util_error_print(WIFI_APPS,"%s %d invalid client count %u\n", __func__, __LINE__, new_csi_data->csi_client_count);
                free(tmp_cli_list);
                return RETURN_ERR;
            }
        }
        /* ---------- end fix 2 */
        new_config_count = queue_count(new_config);
        for (itr=0; itr<new_config_count; itr++) {
            new_csi_data = (csi_data_t *)queue_peek(new_config, itr);
            if ((new_csi_data != NULL) && (new_csi_data->enabled)) {
                for (itrj=0; itrj<new_csi_data->csi_client_count; itrj ++) {
                    found  = false;
                    for (i=0; i<num_unique_mac; i++) {
                        if (memcmp(new_csi_data->csi_client_list[itrj], unique_mac_list[i], sizeof(mac_address_t)) == 0) {
                            found  = true;
                            break;
                        }
                    }
                    if (!found) {
                        num_unique_mac++;
                        if (num_unique_mac > MAX_NUM_CSI_CLIENTS) {
                            wifi_util_error_print(WIFI_APPS,"%s %d MAX_NUM_CSI_CLIENTS reached\n", __func__, __LINE__);
                            goto free_csi_data;
                        } else {
                            memcpy(unique_mac_list[num_unique_mac-1], new_csi_data->csi_client_list[itrj], sizeof(mac_address_t));
                        }
                    }
                }
            }
        }
    }

    current_config_count = queue_count(current_config);
    for (itr=0; itr<current_config_count; itr++) {
        current_csi_data = (csi_data_t *)queue_peek(current_config, itr);
        if (current_csi_data == NULL) {
            continue;
        }
        found = false;
        if (new_config != NULL) {
            new_config_count = queue_count(new_config);
            for (itrj=0; itrj<new_config_count; itrj++) {
                new_csi_data = (csi_data_t *)queue_peek(new_config, itrj);
                if (new_csi_data != NULL) {
                    if (new_csi_data->csi_session_num == current_csi_data->csi_session_num) {
                        found = true;
                    }
               }
            }
        }
        if (!found) {
            csi_del_session(current_csi_data->csi_session_num);
            current_csi_data = (csi_data_t *)queue_remove(current_config, itr);
            if (current_csi_data != NULL) {
                free(current_csi_data);
            }
            current_config_count = queue_count(current_config);
            /* ---------- start fix 4: the element after the removed one moved into index itr; the loop's itr++ skipped it (consecutive stale sessions were never deleted) ---------- */
            itr--;
            /* ---------- end fix 4 */
        }
    }


    if (new_config != NULL) {
        new_config_count = queue_count(new_config);
        for (itr=0; itr<new_config_count; itr++) {
            new_csi_data = (csi_data_t *)queue_peek(new_config, itr);
            if (new_csi_data == NULL) {
                continue;
            }
            memset(tmp_cli_list, 0, tmp_cli_list_size);
            found = false;
            data_change = false;
            if (current_config != NULL) {
                current_config_count = queue_count(current_config);
                for (itrj=0; itrj<current_config_count; itrj++) {
                    current_csi_data = (csi_data_t *)queue_peek(current_config, itrj);
                    if (current_csi_data != NULL) {
                        if (new_csi_data->csi_session_num == current_csi_data->csi_session_num) {
                            found = true;
                            if (memcmp(new_csi_data, current_csi_data, sizeof(csi_data_t)) != 0) {
                                data_change = true;
                            }
                            break;
                        }
                    }
                }
            }

            //Change client macarray to comma seperarted string.
            for (i=0; i<new_csi_data->csi_client_count; i++) {
                to_mac_str(new_csi_data->csi_client_list[i], mac_str);
                strcat(tmp_cli_list, mac_str);
                strcat(tmp_cli_list, ",");
            }
            int len  = strlen(tmp_cli_list);
            if (len > 0) {
                tmp_cli_list[len-1] = '\0';
            }

            if (!found) {
                csi_create_session(new_csi_data->csi_session_num);
                csi_data_t *to_queue = (csi_data_t *)malloc(sizeof(csi_data_t));
                /* ---------- start fix 3: unchecked malloc (memcpy to NULL); undo the session that was just created ---------- */
                if (to_queue == NULL) {
                    wifi_util_error_print(WIFI_APPS,"%s %d malloc failed\n", __func__, __LINE__);
                    csi_del_session(new_csi_data->csi_session_num);
                    free(tmp_cli_list);
                    return RETURN_ERR;
                }
                /* ---------- end fix 3 */
                memcpy(to_queue, new_csi_data, sizeof(csi_data_t));
                queue_push(current_config, to_queue);
                csi_enable_session(new_csi_data->enabled, new_csi_data->csi_session_num);
                csi_set_client_mac(tmp_cli_list, new_csi_data->csi_session_num);
            }

            if (found && data_change) {
                csi_enable_session(new_csi_data->enabled, new_csi_data->csi_session_num);
                csi_set_client_mac(tmp_cli_list, new_csi_data->csi_session_num);
                memcpy(current_csi_data, new_csi_data, sizeof(csi_data_t));
            }
        }
    }

free_csi_data:
    if (tmp_cli_list != NULL) {
        free(tmp_cli_list);
    }
    return RETURN_OK;
}

extern "C" int mwa_call(webconfig_subdoc_decoded_data_t *data) { return webconfig_hal_csi_apply(data); }
