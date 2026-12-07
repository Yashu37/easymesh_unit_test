/* mcm.h - plumbing for the csi_set_client_mac harness (OneWifi source/apps/motion/wifi_motion.c).
 * csi_session_t is declared exactly like wifi_motion.h (MAX_CSI_CLIENTS_PER_SESSION = 50, MAX_CSI_CLIENTMACLIST_STR = 650); the queue, apps manager and csi app are
 * stand-ins that carry only what csi_set_client_mac / csi_disable_client / csi_get_session touch. */
#ifndef MCM_H
#define MCM_H
#include <stddef.h>
#include <stdbool.h>
#include <sys/time.h>
#define MAX_CSI_CLIENTS_PER_SESSION 50
#define MAX_CSI_CLIENTMACLIST_STR 650
#define MIN_CSI_INTERVAL 100
typedef unsigned char mac_address_t[6];
typedef unsigned char mac_addr_t[6];
typedef struct {
    bool enable;
    bool subscribed;
    bool mac_is_connected[MAX_CSI_CLIENTS_PER_SESSION];
    int  csi_time_interval;
    int  no_of_mac;
    int  csi_sess_number;
    int  csi_fd;
    int  ap_index[MAX_CSI_CLIENTS_PER_SESSION];
    mac_address_t mac_list[MAX_CSI_CLIENTS_PER_SESSION];
    struct timeval last_publish_time[MAX_CSI_CLIENTS_PER_SESSION];
} __attribute__((__packed__)) csi_session_t;
typedef struct { void *items[8]; int n; } queue_t;
typedef struct wifi_app wifi_app_t;
typedef int (*csi_start_fn_t)(void *csi_app, unsigned int ap_index, mac_addr_t mac_addr, int sounding_app);
typedef int (*csi_stop_fn_t)(void *csi_app, unsigned int ap_index, mac_addr_t mac_addr, int sounding_app);
struct wifi_app {
    struct { struct {
        struct { queue_t *csi_session_queue; int paused; wifi_app_t *csi_app; } motion;
        struct { struct { csi_start_fn_t csi_start_fn; csi_stop_fn_t csi_stop_fn; } csi_fns; } csi;
    } u; } data;
};
typedef struct { struct { int dummy; } apps_mgr; } wifi_ctrl_t;

#define MCM_SLOT_SZ MAX_CSI_CLIENTMACLIST_STR     /* = sizeof(mac_list) */
#define MCM_PAD     64
#define MCM_INBUF   (MAX_CSI_CLIENTMACLIST_STR * 2 + 64)
#define MCM_MAXS    2
/* queue entry 0 is the session under test (number 5), entry 1 an optional other session */
typedef struct { int present; int enable; int sub; int nmac; int conn; int base; int ap_stale; } mcm_sess_t;
typedef struct {
    const char *test_name;
    const char *list;        /* mac list string passed in ("" allowed); NULL together with gen = 0 means a NULL argument */
    int  gen;                /* >0: ignore list, generate this many tokens (see gen_kind) */
    int  gen_kind;           /* 0: 12-character MACs, even last byte = connected; 1: one-character tokens "1" */
    int  list_null;          /* the mac list argument is NULL */
    int  session;            /* session number passed (5 = the one in the queue) */
    mcm_sess_t s[MCM_MAXS];  /* s[0] the target session (number 5), s[1] another session (number 6) */
    int  ctrl_null, app_null, csi_app_null, paused;
} mcm_case_t;
extern mcm_case_t mcm_suite[];
extern char   mcm_slot[MCM_SLOT_SZ + MCM_PAD];
extern char   mcm_in[MCM_INBUF];
extern char   mcm_ctrl_buf[sizeof(wifi_ctrl_t) + MCM_PAD];
extern char   mcm_app_buf[sizeof(wifi_app_t) + MCM_PAD];
extern char   mcm_csiapp_buf[sizeof(wifi_app_t) + MCM_PAD];
extern queue_t mcm_queue;
extern csi_session_t *mcm_sess[MCM_MAXS];
extern int  mcm_ctrl_null, mcm_app_null;
extern int  mcm_nstops, mcm_nstarts;
extern int  mcm_stop_ap[256], mcm_start_ap[256];
extern unsigned char mcm_stop_mac[256][6], mcm_start_mac[256][6];
extern "C" void mcm_call(char *list, int session);
void construct_csi_set_client_mac_input(const mcm_case_t *tc);
int  test_csi_set_client_mac(const mcm_case_t *tc);
extern "C" void run_all_tests_csi_set_client_mac(void);
#endif
