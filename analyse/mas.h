/* mas.h - plumbing for the assoc_client_response harness (OneWifi source/apps/sm/wifi_sm.c).  client_assoc_data_t / client_assoc_stats_t are declared like wifi_sm.c (BSS_MAX_NUM_STATIONS = 100);
 * sta_data_t is a 64-byte stand-in; wifi_provider_response_t carries the used fields; the wifi manager / platform property stand-ins keep the interface map (rdk_radio_index, index,
 * interface_name[64], vap_name[64] = wifi_vap_name_t).  MAX_NUM_RADIOS = 3, MAX_NUM_VAP_PER_RADIO = 4 (stand-ins). */
#ifndef MAS_H
#define MAS_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#define MAX_NUM_RADIOS 3
#define MAX_NUM_VAP_PER_RADIO 4
#define BSS_MAX_NUM_STATIONS 100
typedef unsigned int UINT;
typedef struct { unsigned char mac[6]; unsigned char pad[58]; } sta_data_t;
typedef struct { sta_data_t assoc_stats[BSS_MAX_NUM_STATIONS]; size_t stat_array_size; } client_assoc_data_t;
typedef struct { client_assoc_data_t client_assoc_data[MAX_NUM_VAP_PER_RADIO]; unsigned int assoc_stats_vap_presence_mask; unsigned int req_stats_vap_mask; } client_assoc_stats_t;
typedef struct { unsigned int radio_index; unsigned int vap_index; } wifi_mon_stats_args_t;
typedef struct { wifi_mon_stats_args_t args; void *stat_pointer; unsigned int stat_array_size; } __attribute__((packed)) wifi_provider_response_t;
typedef struct { unsigned int rdk_radio_index; char interface_name[64]; unsigned int index; char vap_name[64]; } wifi_interface_name_idex_map_t;
typedef struct { unsigned int numRadios; wifi_interface_name_idex_map_t interface_map[MAX_NUM_RADIOS * MAX_NUM_VAP_PER_RADIO]; } wifi_platform_property_t;
typedef struct { struct { wifi_platform_property_t wifi_prop; } hal_cap; } wifi_mgr_t;

#define MAS_PAD 256
typedef struct {
    const char *test_name;
    int resp_null, mgr_null, stats_null;
    unsigned radio, vap_index;
    int stat_n;            /* stat_array_size (the stat buffer holds exactly that many sta_data_t) */
    int stat_ptr_null;     /* stat_pointer NULL */
    int layout;            /* 0 standard (radio r: indexes r*4 .. r*4+3), 1 every entry belongs to radio 2 (rdk_radio_index = 2), 2 target vap has a long name, 3 target interface_name empty */
    int namelen;           /* layout 2: length of the target vap name */
    unsigned req_mask, pre_mask;
    int prefill;           /* fill the target vap's stats with sentinel bytes first */
} mas_case_t;
extern mas_case_t mas_suite[];
extern char mas_resp_buf[sizeof(wifi_provider_response_t) + MAS_PAD];
extern char mas_mgr_buf[sizeof(wifi_mgr_t) + MAS_PAD];
extern int  mas_mgr_null, mas_nready; extern void *mas_ready_stats[4]; extern size_t mas_ready_num[4]; extern unsigned mas_ready_mask[4], mas_ready_radio[4];
extern void *mas_stat_buf;
extern "C" client_assoc_stats_t **mas_stats_slot(void);
extern "C" int mas_call(wifi_provider_response_t *r);
void construct_assoc_client_response_sm_input(const mas_case_t *tc);
void mas_free_inputs(void);
#endif
