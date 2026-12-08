/* mch.h - plumbing for the client_hal_to_sample harness (OneWifi source/apps/sm/sm_client_cache.c).  Types are stand-ins declared like dpp_client.h / dpp_types.h / sm_cache.h /
 * wifi_hal_generic.h: ssid_t = char[32], if_name_t = char[16] (IF_NAME_LEN), dpp_client_info_t {type, mac[6], ifname[RADIO_IFNAME_LEN = 16], essid[RADIO_ESSID_LEN + 1 = 129]},
 * dpp_client_stats_t, wifi_associated_dev3_t reduced to the fields client_hal_to_sample reads.  wifi_mgr_t keeps the interface map (rdk_radio_index, index, interface_name[64],
 * vap_name[64]); MAX_NUM_RADIOS = 3, MAX_NUM_VAP_PER_RADIO = 4 (stand-ins). */
#ifndef MCH_H
#define MCH_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#define MAX_NUM_RADIOS 3
#define MAX_NUM_VAP_PER_RADIO 4
#define RADIO_IFNAME_LEN 16
#define RADIO_ESSID_LEN 128
#define IF_NAME_LEN 16
typedef unsigned int UINT; typedef unsigned long ULONG; typedef unsigned long long ULLONG; typedef int INT; typedef int BOOL;
typedef unsigned char mac_address_t[6];
typedef char mac_addr_str_t[18];
typedef char ssid_t[32];
typedef char if_name_t[IF_NAME_LEN];
typedef char ifname_t[RADIO_IFNAME_LEN];
typedef char radio_essid_t[RADIO_ESSID_LEN + 1];
typedef enum { RADIO_TYPE_NONE = 0, RADIO_TYPE_2G, RADIO_TYPE_5G, RADIO_TYPE_5GL, RADIO_TYPE_5GU, RADIO_TYPE_6G } radio_type_t;
typedef enum { WIFI_FREQUENCY_2_4_BAND = 0x1, WIFI_FREQUENCY_5_BAND = 0x2, WIFI_FREQUENCY_5L_BAND = 0x4, WIFI_FREQUENCY_5H_BAND = 0x8, WIFI_FREQUENCY_6_BAND = 0x10 } wifi_freq_bands_t;
typedef struct { void *a, *b; unsigned n; } ds_dlist_t_;
typedef struct { radio_type_t type; mac_address_t mac; ifname_t ifname; radio_essid_t essid; } dpp_client_info_t;
typedef struct { uint64_t bytes_tx, bytes_rx, frames_tx, frames_rx, retries_rx, retries_tx, errors_rx, errors_tx; double rate_rx, rate_tx; int32_t rssi; double rate_rx_perceived, rate_tx_perceived; } dpp_client_stats_t;
typedef struct { dpp_client_info_t info; dpp_client_stats_t stats; ds_dlist_t_ stats_rx, stats_tx, tid_record_list; uint32_t is_connected, connected, disconnected; uint64_t connect_ts, disconnect_ts, duration_ms; uint32_t uapsd; ds_dlist_t_ node; } dpp_client_record_t;
typedef struct { uint64_t connect_ts, disconnect_ts, duration_ms; } sm_client_conn_t;
typedef struct { mac_address_t cli_MACAddress; UINT cli_LastDataDownlinkRate, cli_LastDataUplinkRate; BOOL cli_Active; INT cli_SNR; ULONG cli_BytesSent, cli_BytesReceived; UINT cli_Disassociations; ULLONG cli_Associations;
                 ULONG cli_PacketsReceived, cli_ErrorsSent, cli_RetransCount; ULLONG cli_TxFrames, cli_RxRetries, cli_RxErrors; } wifi_associated_dev3_t;
typedef struct { unsigned int rdk_radio_index; char interface_name[64]; unsigned int index; char vap_name[64]; } wifi_interface_name_idex_map_t;
typedef struct { unsigned int numRadios; wifi_interface_name_idex_map_t interface_map[MAX_NUM_RADIOS * MAX_NUM_VAP_PER_RADIO]; } wifi_platform_property_t;
typedef struct { struct { wifi_platform_property_t wifi_prop; } hal_cap; } wifi_mgr_t;

#define MCH_PAD 256
typedef struct {
    const char *test_name;
    int nul;        /* 0 none, 1 result NULL, 2 dev3 NULL, 3 conn_info NULL, 4 ssid NULL, 5 ifname NULL, 6 wifi manager NULL */
    unsigned radio; /* radio_index */
    int map;        /* 0 vap names *_2g / *_5g / *_6g, 1 *_2g / *_5gl / *_5gh, 2 names without a band tag */
    int ssidlen;    /* characters in the ssid; 32 fills ssid_t completely (no terminator) */
    int iflen;      /* characters in the ifname; 16 fills if_name_t completely (no terminator) */
    int dev;        /* 0 typical, 1 all zero, 2 maximum values, 3 negative SNR, 4 cli_Active = 2 */
    int conn;       /* 0 typical, 1 zero, 2 maximum */
    int last;
} mch_case_t;
extern mch_case_t mch_suite[];
extern char mch_ssid_buf[sizeof(ssid_t) + MCH_PAD], mch_if_buf[sizeof(if_name_t) + MCH_PAD], mch_dev_buf[sizeof(wifi_associated_dev3_t) + MCH_PAD], mch_conn_buf[sizeof(sm_client_conn_t) + MCH_PAD], mch_mgr_buf[sizeof(wifi_mgr_t) + MCH_PAD];
extern int mch_mgr_null;
extern "C" int mch_call(unsigned radio, char *ssid, char *ifname, wifi_associated_dev3_t *dev3, sm_client_conn_t *conn, dpp_client_record_t *result);
void construct_client_hal_to_sample_input(const mch_case_t *tc);
#endif
