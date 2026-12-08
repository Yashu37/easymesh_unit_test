/* mca.h - plumbing for the client_sample_add harness (OneWifi source/apps/sm/sm_client_cache.c).  The dpp / wifi types are stand-ins like in mch.h (ssid_t = char[32], if_name_t = char[16],
 * dpp_client_record_t, wifi_associated_dev3_t, wifi manager with the interface map); sm_client_id_t / sm_client_t / sm_client_cache_t and the collection.h hash map / queue types are declared
 * exactly like sm_cache.h (SM_CLIENT_ID_LEN = 6 * 2 + 1 + 8, id = char[22]) and collection.h; ds_dlist is a minimal stand-in (init with the node offset, insert_tail). */
#ifndef MCA_H
#define MCA_H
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


typedef struct element_t { void *data; struct element_t *next; } element_t;
typedef struct { void *data; char *key; } hash_element_t;
typedef struct { element_t *head; uint32_t count; } queue_t;
typedef struct { queue_t *queue; element_t *itr; } hash_map_t;
#define HASH_MAP_MAX_KEY_SIZE 100
#define SM_CLIENT_ID_LEN (6 * 2 + 1 + 8)
typedef char sm_client_id_t[SM_CLIENT_ID_LEN + 1];
typedef ds_dlist_t_ ds_dlist_t;
typedef struct { sm_client_id_t id; ds_dlist_t samples; bool is_updated; } sm_client_t;
typedef struct { hash_map_t *clients; } sm_client_cache_t;
#define MCA_PAD 256
typedef struct {
    const char *test_name;
    int nul;        /* 0 none, 1 cache NULL, 2 dev3 NULL, 3 conn_info NULL, 4 ssid NULL, 5 ifname NULL, 6 cache->clients NULL */
    unsigned radio, vap;
    int mac;        /* 0 normal, 1 all zero, 2 all 0xff */
    int others;     /* other clients already in the cache */
    int prior;      /* samples of the target client already in the cache */
    int fail_at;    /* the n-th allocation (client, key copy, hash element, queue element) fails; 0 none */
    int fail_sample;/* dpp_client_record_alloc fails */
    int ssidlen, iflen;
    int last;
} mca_case_t;
extern mca_case_t mca_suite[];
extern char mca_ssid_buf[sizeof(ssid_t) + MCA_PAD], mca_if_buf[sizeof(if_name_t) + MCA_PAD], mca_dev_buf[sizeof(wifi_associated_dev3_t) + MCA_PAD], mca_conn_buf[sizeof(sm_client_conn_t) + MCA_PAD],
            mca_mgr_buf[sizeof(wifi_mgr_t) + MCA_PAD], mca_cache_buf[sizeof(sm_client_cache_t) + MCA_PAD];
extern int mca_mgr_null;
extern "C" int mca_call(sm_client_cache_t *cache, unsigned radio, unsigned vap, char *ssid, char *ifname, wifi_associated_dev3_t *dev3, sm_client_conn_t *conn);
extern "C" void mca_set_fail(int at, int sample);
extern "C" hash_map_t *mca_map_create(void);
extern "C" void *mca_map_get(hash_map_t *m, const char *key);
extern "C" unsigned mca_map_count(hash_map_t *m);
extern "C" void mca_samples_count(sm_client_t *c, int *n, dpp_client_record_t **tail);
extern "C" void mca_cleanup(sm_client_cache_t *cache, int *leaked_blocks, int *leaked_samples);
void construct_client_sample_add_input(const mca_case_t *tc);
#endif
