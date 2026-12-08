/* moc.h - plumbing for the off_chan_scan_init harness (OneWifi source/apps/ocs/wifi_ocs.c).  off_channel_param_t is declared exactly like wifi_ocs.h; wifiCountryEnumStrMapMember like wifi_util.h.
 * The manager, controller, app and radio operation structs are reduced stand-ins that carry only what the function touches.  MAX_NUM_RADIOS = 3; the country table has MOC_NCC (8) entries
 * (the real table has MAX_WIFI_COUNTRYCODE = 252). */
#ifndef MOC_H
#define MOC_H
#include <stddef.h>
#include <stdbool.h>
#include <pthread.h>
typedef unsigned long ULONG;
typedef unsigned int UINT;
#define MAX_NUM_RADIOS 3
#define MAX_5G_CHANNELS 25
#define MOC_NCC 8
typedef struct {
    ULONG            TscanMsec;
    ULONG            NscanSec;
    ULONG            TidleSec;
    int              curr_off_channel_scan_period;
    unsigned int     radio_index;
    bool             is_scan_running;
    UINT             curr_prim_channel;
    UINT             chan_list[MAX_5G_CHANNELS];
    int              ocs_scheduler_id;
    bool             off_scan_rfc;
    pthread_mutex_t  lock;
} off_channel_param_t;
struct wifiCountryEnumStrMapMember { int countryCode; char countryStr[4]; char countryId[4]; };
extern struct wifiCountryEnumStrMapMember wifiCountryMapMembers[MOC_NCC];
typedef struct { int dummy; } wifi_apps_mgr_t;
typedef struct { void *sched; wifi_apps_mgr_t apps_mgr; } wifi_ctrl_t;
typedef struct { struct { struct { off_channel_param_t ocs[MAX_NUM_RADIOS]; } u; } data; } wifi_app_t;
typedef struct { UINT channel; int countryCode; } wifi_radio_operationParam_t;
typedef struct {
    struct { bool dfs_rfc; bool dfsatbootup_rfc; bool wifi_offchannelscan_app_rfc; } rfc_dml_parameters;
    struct { struct { int band; } oper; } radio_config[MAX_NUM_RADIOS];
    struct { struct { void (*CcspTraceDebugRdkb_fn)(const char *, ...); void (*CcspTraceErrorRdkb_fn)(const char *, ...); void (*CcspTraceInfoRdkb_fn)(const char *, ...); } desc; } wifi_ccsp;
} wifi_mgr_t;
typedef enum { mon_stats_request_state_start = 1, mon_stats_request_state_stop } wifi_mon_stats_request_state_t;

#define MOC_PAD 2048
#define MOC_SCHED_ID 77
typedef struct {
    const char *test_name;
    unsigned idx;               /* radio_index */
    int band;                   /* 1 2.4G, 2 5G, 4 5L, 8 5H, 16 6G */
    int rfc, dfs, dfsboot;      /* wifi_offchannelscan_app_rfc, dfs_rfc, dfsatbootup_rfc */
    int tscan, nscan, tidle;    /* TscanMsec, NscanSec, TidleSec */
    int curr, sched;            /* curr_off_channel_scan_period, ocs_scheduler_id on entry */
    int mgr_null, ctrl_null, oper_null;
    int cc;                     /* radioOperation->countryCode (table: 0 US, 1 CA, 2 GB, 3 DE, 4 JP, 5 FR, 6 AU, 7 CN) */
    int push_ret;               /* return of push_ocs_config_event_to_monitor_queue */
} moc_case_t;
extern moc_case_t moc_suite[];
extern char moc_mgr_buf[sizeof(wifi_mgr_t) + MOC_PAD];
extern char moc_ctrl_buf[sizeof(wifi_ctrl_t) + MOC_PAD];
extern char moc_app_buf[sizeof(wifi_app_t) + MOC_PAD];
extern char moc_oper_buf[sizeof(wifi_radio_operationParam_t) + MOC_PAD];
extern int  moc_mgr_null, moc_ctrl_null, moc_oper_null, moc_push_ret, moc_ncalls; extern char moc_calls[16][96];
extern "C" int moc_call(unsigned int idx);
void construct_off_chan_scan_init_input(const moc_case_t *tc);
#endif
