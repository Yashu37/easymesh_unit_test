/*
 * HANDLER: client_hal_to_sample
 *
 * client_hal_to_sample is copied VERBATIM from OneWifi source/apps/sm/sm_client_cache.c (it is static there; fixes 1-3 below).  radio_index_to_dpp_radio_type, radio_index_to_radio_type_str,
 * freq_band_to_dpp_radio_type (sm_utils.c), convert_radio_index_to_freq_band, to_mac_str (wifi_util.c) and radio_get_name_from_type (dpp_types.h) are copied VERBATIM as static helpers.
 * Local array: mac_str (mac_addr_str_t = char[18]) is an auto array (stack redzone).  The caller-owned ssid_t (char[32]) and if_name_t (char[16]) are POISONED past their size by the runner
 * (a full 32-character SSID has no terminator); the result record is an exact-size heap block.  The log print formats the %s arguments (vsnprintf) like the real wifi_util_dbg_print.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "mch.h"

#define RETURN_OK 0
#define RETURN_ERR -1
#define WIFI_SM 0
#define WIFI_APPS 0
#define WIFI_CTRL 0
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
static void mch_print(int m, const char *fmt, ...) { char sc[4096]; va_list ap; (void)m; va_start(ap, fmt); vsnprintf(sc, sizeof(sc), fmt, ap); va_end(ap); }
#define wifi_util_dbg_print   mch_print
#define wifi_util_info_print  mch_print
#define wifi_util_error_print mch_print
#define CHECK_NULL(X)          \
    do  {                      \
        if ((X) == NULL) {     \
            wifi_util_error_print(WIFI_APPS, "%s:%d: %s is NULL\n", __func__, __LINE__, #X); \
            return RETURN_ERR; \
        }                      \
    } while (0)

int mch_mgr_null;
static wifi_mgr_t *get_wifimgr_obj(void) { return mch_mgr_null ? NULL : (wifi_mgr_t *)mch_mgr_buf; }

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
#define NAME_FREQUENCY_2_4_G "2g"
#define NAME_FREQUENCY_5_G "5g"
#define NAME_FREQUENCY_6_G "6g"
#define NAME_FREQUENCY_5H_G "5gh"
#define NAME_FREQUENCY_5L_G "5gl"
#define RADIO_TYPE_STR_2G "2.4G"
#define RADIO_TYPE_STR_5G "5G"
#define RADIO_TYPE_STR_5GL "5GL"
#define RADIO_TYPE_STR_5GU "5GU"
#define RADIO_TYPE_STR_6G "6G"

/* --- copied verbatim from lib/datapipeline/dpp_types.h --- */
static inline char * radio_get_name_from_type(
                radio_type_t                radio_type)
{
    switch (radio_type)
    {
        case RADIO_TYPE_2G:
            return (char *)RADIO_TYPE_STR_2G;
            break;
        case RADIO_TYPE_5G:
            return (char *)RADIO_TYPE_STR_5G;
            break;
        case RADIO_TYPE_5GL:
            return (char *)RADIO_TYPE_STR_5GL;
            break;
        case RADIO_TYPE_5GU:
            return (char *)RADIO_TYPE_STR_5GU;
            break;
        case RADIO_TYPE_6G:
            return (char *)RADIO_TYPE_STR_6G;
            break;
        default:
            break;
    }
    return (char *)"unknown";
}

/* --- copied verbatim from source/utils/wifi_util.c --- */
static char *to_mac_str(mac_address_t mac, mac_addr_str_t key)
{
    snprintf(key, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    return (char *)key;
}

static int convert_radio_index_to_freq_band(wifi_platform_property_t *wifi_prop, unsigned int radio_index,
    int *band)
{
    int index, num_vaps;
    wifi_interface_name_idex_map_t *if_prop;

    TOTAL_INTERFACES(num_vaps, wifi_prop);
    if_prop = wifi_prop->interface_map;

    for (index = 0; index < num_vaps; index++) {
        if (if_prop->rdk_radio_index == radio_index) {
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_2_4_G)) {
                *band = WIFI_FREQUENCY_2_4_BAND;
                return RETURN_OK;
            }
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_5L_G)) {
                *band = WIFI_FREQUENCY_5L_BAND;
                return RETURN_OK;
            }
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_5H_G)) {
                *band = WIFI_FREQUENCY_5H_BAND;
                return RETURN_OK;
            }
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_5_G)) {
                *band = WIFI_FREQUENCY_5_BAND;
                return RETURN_OK;
            }
            if (strstr(if_prop->vap_name, NAME_FREQUENCY_6_G)) {
                *band = WIFI_FREQUENCY_6_BAND;
                return RETURN_OK;
            }
        }
        if_prop++;
    }

    return RETURN_ERR;
}

/* --- copied verbatim from source/apps/sm/sm_utils.c --- */
typedef struct { wifi_freq_bands_t freq_band; radio_type_t radio_type; } band_to_dpp_radio_t;
static const band_to_dpp_radio_t freq_band_to_radio_type_mapping[] = {
    {WIFI_FREQUENCY_2_4_BAND, RADIO_TYPE_2G},
    {WIFI_FREQUENCY_5_BAND,   RADIO_TYPE_5G},
    {WIFI_FREQUENCY_5L_BAND,  RADIO_TYPE_5GL},
    {WIFI_FREQUENCY_5H_BAND,  RADIO_TYPE_5GU},
    {WIFI_FREQUENCY_6_BAND,   RADIO_TYPE_6G},
};

static radio_type_t freq_band_to_dpp_radio_type(wifi_freq_bands_t freq_band)
{
    for (size_t i = 0; i < ARRAY_SIZE(freq_band_to_radio_type_mapping); i++) {
        if (freq_band == freq_band_to_radio_type_mapping[i].freq_band) {
            return freq_band_to_radio_type_mapping[i].radio_type;
        }
    }
    wifi_util_error_print(WIFI_SM, "%s:%d failed to convert freq_band=%d\n",__func__, __LINE__, freq_band);
    return RADIO_TYPE_NONE;
}

static radio_type_t radio_index_to_dpp_radio_type(unsigned int radio_index)
{
    wifi_freq_bands_t freq_band;
    wifi_mgr_t *wifi_mgr = get_wifimgr_obj();
    /* ---------- start fix 3: NULL wifi manager (no band mapping: radio type NONE, like an invalid radio_index) ---------- */
    if (wifi_mgr == NULL) {
        return RADIO_TYPE_NONE;
    }
    /* ---------- end fix 3 */
    wifi_platform_property_t *wifi_prop = &wifi_mgr->hal_cap.wifi_prop;

    if (radio_index >= MAX_NUM_RADIOS) {
        wifi_util_error_print(WIFI_SM, "%s:%d invalid radio_index=%d\n", __func__, __LINE__, radio_index);
        return RADIO_TYPE_NONE;
    }

    if (convert_radio_index_to_freq_band(wifi_prop, radio_index, (int*)&freq_band)) {
        wifi_util_error_print(WIFI_SM, "%s:%d failed to convert radio_index=%d to freq_band\n", __func__, __LINE__, radio_index);
        return RADIO_TYPE_NONE;
    }

    return freq_band_to_dpp_radio_type(freq_band);
}

static char* radio_index_to_radio_type_str(unsigned int radio_index)
{
    radio_type_t radio_type;

    radio_type = radio_index_to_dpp_radio_type(radio_index);

    return radio_get_name_from_type(radio_type);
}

/* --- copied verbatim from source/apps/sm/sm_client_cache.c --- */
static int client_hal_to_sample(unsigned int radio_index, ssid_t ssid, if_name_t ifname,
                                wifi_associated_dev3_t *dev3, sm_client_conn_t *conn_info,
                                dpp_client_record_t *result)
{
    CHECK_NULL(result);
    CHECK_NULL(dev3);
    CHECK_NULL(conn_info);
    /* ---------- start fix 1: NULL ssid / ifname ---------- */
    CHECK_NULL(ssid);
    CHECK_NULL(ifname);
    /* ---------- end fix 1 */

    result->info.type = radio_index_to_dpp_radio_type(radio_index);

    memcpy(result->info.mac, dev3->cli_MACAddress, sizeof(result->info.mac));
    /* ---------- start fix 2: ssid_t is char[32] and a full 32-character SSID has no terminator: copy at most sizeof(ssid_t) bytes ---------- */
    strncpy(result->info.essid, ssid, sizeof(ssid_t));
    result->info.essid[sizeof(ssid_t)] = '\0';
    /* ---------- end fix 2 */
    strncpy(result->info.ifname, ifname, sizeof(result->info.ifname) - 1);

    result->stats.bytes_tx   = (uint64_t)dev3->cli_BytesSent;
    result->stats.frames_tx  = (uint64_t)dev3->cli_TxFrames;
    result->stats.retries_tx = (uint64_t)dev3->cli_RetransCount;
    result->stats.errors_tx  = (uint64_t)dev3->cli_ErrorsSent;

    result->stats.bytes_rx   = (uint64_t)dev3->cli_BytesReceived;
    result->stats.frames_rx  = (uint64_t)dev3->cli_PacketsReceived;
    result->stats.retries_rx = (uint64_t)dev3->cli_RxRetries;
    result->stats.errors_rx  = (uint64_t)dev3->cli_RxErrors;

    result->stats.rate_tx    = (double)dev3->cli_LastDataDownlinkRate;
    result->stats.rate_rx    = (double)dev3->cli_LastDataUplinkRate;

    result->stats.rssi = dev3->cli_SNR;

    result->is_connected   = dev3->cli_Active;
    result->connected      = dev3->cli_Associations;
    result->disconnected   = dev3->cli_Disassociations;
    result->connect_ts     = conn_info->connect_ts;
    result->disconnect_ts  = conn_info->disconnect_ts;
    result->duration_ms    = conn_info->duration_ms;

    mac_addr_str_t mac_str = {0};
    to_mac_str(dev3->cli_MACAddress, mac_str);
    wifi_util_dbg_print(WIFI_SM, "%s:%d: Fetched client %s sample on %s ifname %.*s SSID %.*s\n", __func__, __LINE__, mac_str, radio_index_to_radio_type_str(radio_index), (int)sizeof(if_name_t), ifname, (int)sizeof(ssid_t), ssid); /* fix 2b: bounded %s */

    return RETURN_OK;
}

extern "C" int mch_call(unsigned radio, char *ssid, char *ifname, wifi_associated_dev3_t *dev3, sm_client_conn_t *conn, dpp_client_record_t *result)
{ return client_hal_to_sample(radio, ssid, ifname, dev3, conn, result); }
