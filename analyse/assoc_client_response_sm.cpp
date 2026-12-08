/*
 * HANDLER: assoc_client_response (source/apps/sm/wifi_sm.c copy; the source/apps/em/wifi_em.c copy has its own harness in assoc_client_response.cpp)
 *
 * assoc_client_response is copied VERBATIM from OneWifi source/apps/sm/wifi_sm.c (fixes 1-4 below; made static here only to avoid the link clash with the em copy); convert_vap_index_to_name, convert_vap_name_to_array_index, get_vap_index_property and
 * get_vap_name_property are copied VERBATIM from source/utils/wifi_util.c (made static).  The global client_assoc_stats is made static here (the runner reaches it through mas_stats_slot()).
 * Local array: vap_name[32], filled by convert_vap_index_to_name with strcpy(vap_name, prop->vap_name) where the interface map keeps wifi_vap_name_t (char[64]).  It is an auto array (ASan
 * stack redzones).  The destination client_assoc_stats is a heap block of exactly MAX_NUM_RADIOS * sizeof(client_assoc_stats_t) (redzone at the end), the stat buffer a heap block of exactly
 * stat_array_size * sizeof(sta_data_t).  The RUNNER poisons the caller-owned provider response and the wifi manager stand-in past their sizes.  handle_ready_client_stats is a recorder.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "mas.h"

#define WIFI_SM 0
#define RETURN_OK 0
#define RETURN_ERR -1
#define __FUNCTION__ __func__
static void mas_print(int m, const char *fmt, ...) { char sc[2048]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mas_print
#define wifi_util_info_print  mas_print
#define wifi_util_error_print mas_print
#define WIFI_CTRL 0
#define WIFI_WEBCONFIG 0

static wifi_mgr_t *get_wifimgr_obj(void) { return mas_mgr_null ? NULL : (wifi_mgr_t *)mas_mgr_buf; }
static int handle_ready_client_stats(client_assoc_data_t *stats, size_t stats_num, unsigned int vap_mask, unsigned int radio_index)
{ if (mas_nready < 4) { mas_ready_stats[mas_nready] = stats; mas_ready_num[mas_nready] = stats_num; mas_ready_mask[mas_nready] = vap_mask; mas_ready_radio[mas_nready] = radio_index; } mas_nready++; return RETURN_OK; }

#define TOTAL_INTERFACES(num_iface, wifi_prop) {\
    do {\
        num_iface = 0;\
        for(UINT i = 0; i < wifi_prop->numRadios*MAX_NUM_VAP_PER_RADIO; ++i) {\
            if ((wifi_prop->interface_map[i].interface_name[0] != '\0') && (wifi_prop->interface_map[i].vap_name[0] != '\0')) {\
                ++num_iface;\
            }\
        }\
    } while (0);\
}
static wifi_interface_name_idex_map_t* get_vap_index_property(wifi_platform_property_t *wifi_prop, unsigned int vap_index, const char *func);
static wifi_interface_name_idex_map_t* get_vap_name_property(wifi_platform_property_t *wifi_prop, char *vap_name, const char *func);
#define GET_VAP_INDEX_PROPERTY(wifi_prop, vap_index) ({wifi_interface_name_idex_map_t *__if_prop = get_vap_index_property(wifi_prop, vap_index, __func__); __if_prop;})
#define GET_VAP_NAME_PROPERTY(wifi_prop, vap_name)   ({wifi_interface_name_idex_map_t *__if_prop = get_vap_name_property(wifi_prop, vap_name, __func__); __if_prop;})

/* --- copied verbatim from source/utils/wifi_util.c --- */
static wifi_interface_name_idex_map_t* get_vap_index_property(wifi_platform_property_t *wifi_prop, unsigned int vap_index, const char *func)
{
    wifi_interface_name_idex_map_t *if_prop = NULL;
    UINT total_vaps;

    TOTAL_INTERFACES(total_vaps, wifi_prop);
    for (UINT i = 0; i < total_vaps; ++i) {
        if (wifi_prop->interface_map[i].index == vap_index) {
            if_prop = &wifi_prop->interface_map[i];
            break;
        }
    }

    return if_prop;
}

static wifi_interface_name_idex_map_t* get_vap_name_property(wifi_platform_property_t *wifi_prop, char *vap_name, const char *func)
{
    wifi_interface_name_idex_map_t *if_prop = NULL;
    UINT total_vaps;

    TOTAL_INTERFACES(total_vaps, wifi_prop);
    for (UINT i = 0; i < total_vaps; ++i) {
        if (!strcmp(vap_name, wifi_prop->interface_map[i].vap_name)) {
            if_prop = &wifi_prop->interface_map[i];
            break;
        }
    }

    return if_prop;
}

static int convert_vap_name_to_array_index(wifi_platform_property_t *wifi_prop, char *vap_name)
{
    UINT radio_index = 0;
    UINT vap_index = 0;
    int vap_array_index = -1;
    wifi_interface_name_idex_map_t *if_prop;

    if_prop = GET_VAP_NAME_PROPERTY(wifi_prop, vap_name);
    if (if_prop) {
        radio_index = if_prop->rdk_radio_index;
        vap_index = if_prop->index;

        UINT total_vaps = wifi_prop->numRadios * MAX_NUM_VAP_PER_RADIO;

        for (UINT i = 0; i < total_vaps; i++) {
            if (wifi_prop->interface_map[i].rdk_radio_index == radio_index) {
                vap_array_index++;
            }
            if (wifi_prop->interface_map[i].index == vap_index) {
                break;
            }
        }
   }

    if (vap_array_index == -1) {
        wifi_util_dbg_print(WIFI_CTRL,"%s:%d: Error, could not find vap index for '%s'\n",__func__, __LINE__, vap_name);
    }

    return vap_array_index;
}

static int convert_vap_index_to_name(wifi_platform_property_t* wifi_prop, int vap_index, char *vap_name)
{
    wifi_interface_name_idex_map_t *prop = NULL;

    prop = GET_VAP_INDEX_PROPERTY(wifi_prop, vap_index);
    if (prop) {
        strcpy(vap_name, prop->vap_name);
    } else {
        wifi_util_dbg_print(WIFI_WEBCONFIG, "%s - convert VAP index %d to VAP name failed\n", __func__, vap_index);
    }

    return (prop) ? RETURN_OK : RETURN_ERR;
}

/* --- copied verbatim from source/apps/sm/wifi_sm.c --- */
static client_assoc_stats_t *client_assoc_stats = NULL; //allocate during app init
extern "C" client_assoc_stats_t **mas_stats_slot(void) { return &client_assoc_stats; }

static int assoc_client_response(wifi_provider_response_t *provider_response)
{
    unsigned int radio_index = 0;
    unsigned int vap_index = 0;
    int vap_array_index = 0;
    /* ---------- start fix 1: NULL response / wifi manager / stats table ---------- */
    if (provider_response == NULL) {
        return RETURN_ERR;
    }
    /* ---------- end fix 1 */
    radio_index = provider_response->args.radio_index;
    vap_index = provider_response->args.vap_index;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    /* ---------- start fix 2: vap_name holds a wifi_vap_name_t (64 bytes), 32 overflowed ---------- */
    char vap_name[64];
    /* ---------- end fix 2 */
    /* ---------- start fix 1b ---------- */
    if (wifi_mgr == NULL || client_assoc_stats == NULL) {
        return RETURN_ERR;
    }
    /* ---------- end fix 1b */
    /* ---------- start fix 3: radio_index, vap_index (1 << vap_index), station count and stat pointer ---------- */
    if (radio_index >= MAX_NUM_RADIOS || vap_index >= 32 || provider_response->stat_array_size > BSS_MAX_NUM_STATIONS ||
        (provider_response->stat_array_size > 0 && provider_response->stat_pointer == NULL)) {
        return RETURN_ERR;
    }
    /* ---------- end fix 3 */

    if (convert_vap_index_to_name(&wifi_mgr->hal_cap.wifi_prop, vap_index, vap_name) != RETURN_OK) {
        wifi_util_error_print(WIFI_SM,"%s:%d: convert_vap_index_to_name failed for vap_index : %d\r\n",__func__, __LINE__, vap_index);
        return RETURN_ERR;
    }

    vap_array_index = convert_vap_name_to_array_index(&wifi_mgr->hal_cap.wifi_prop, vap_name);
    if (vap_array_index == -1) {
        wifi_util_error_print(WIFI_SM,"%s:%d: convert_vap_name_to_array_index failed for vap_name: %s\r\n",__func__, __LINE__, vap_name);
        return RETURN_ERR;
    }

    /* ---------- start fix 4: vap array index beyond MAX_NUM_VAP_PER_RADIO ---------- */
    if (vap_array_index >= MAX_NUM_VAP_PER_RADIO) {
        return RETURN_ERR;
    }
    /* ---------- end fix 4 */
    memset(client_assoc_stats[radio_index].client_assoc_data[vap_array_index].assoc_stats, 0, sizeof(client_assoc_stats[radio_index].client_assoc_data[vap_array_index].assoc_stats));
    memcpy(client_assoc_stats[radio_index].client_assoc_data[vap_array_index].assoc_stats, provider_response->stat_pointer, (sizeof(sta_data_t)*provider_response->stat_array_size));
    client_assoc_stats[radio_index].client_assoc_data[vap_array_index].stat_array_size = provider_response->stat_array_size;
    client_assoc_stats[radio_index].assoc_stats_vap_presence_mask |= (1 << vap_index);

    wifi_util_dbg_print(WIFI_SM,"%s:%d: vap_index : %d client array size : %d \r\n",__func__, __LINE__, vap_index, provider_response->stat_array_size);

    if ((client_assoc_stats[radio_index].assoc_stats_vap_presence_mask == client_assoc_stats[radio_index].req_stats_vap_mask)) {
        wifi_util_dbg_print(WIFI_SM,"%s:%d: push to dpp for radio_index : %d \r\n",__func__, __LINE__, radio_index);
        handle_ready_client_stats(client_assoc_stats[radio_index].client_assoc_data,
                                  MAX_NUM_VAP_PER_RADIO,
                                  client_assoc_stats[radio_index].assoc_stats_vap_presence_mask,
                                  radio_index);
        client_assoc_stats[radio_index].assoc_stats_vap_presence_mask = 0;
    }

    return RETURN_OK;
}

extern "C" int mas_call(wifi_provider_response_t *r) { return assoc_client_response(r); }
