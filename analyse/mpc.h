/* mpc.h - plumbing for the process_csi_data harness (OneWifi source/apps/motion/wifi_motion.c).  csi_session_t is declared exactly like wifi_motion.h; the app and the csi device data are reduced
 * stand-ins that carry only what the function reads (app->data.u.motion.paused, csi_dev_data->sta_mac). */
#ifndef MPC_H
#define MPC_H
#include <stddef.h>
#include <stdbool.h>
#include <sys/time.h>
#define MAX_CSI_CLIENTS_PER_SESSION 50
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
typedef struct { struct { struct { int paused; } motion; } u; } mpc_data_t;
typedef struct { mpc_data_t data; } wifi_app_t;
typedef struct { mac_addr_t sta_mac; } wifi_csi_dev_t;

#define MPC_PAD  64
#define MPC_MAXS 3
#define MPC_NOW_SEC 1000000
/* ago: milliseconds since the last publish of every client of the session; -1 = never (zero timeval) */
typedef struct { int present; int enable; int sub; int interval; int nmac; unsigned long long conn; int base; int ago; } mpc_sess_t;
typedef struct {
    const char *test_name;
    int app_null, queue_null, paused, dev_null;
    int tbase, tidx;            /* sta_mac = {0xAA, tbase, 0, 0, 0, tidx}; session macs are {0xAA, base, 0, 0, 0, index} */
    mpc_sess_t s[MPC_MAXS];
    int null_entry;             /* queue entry replaced by NULL (-1 none) */
} mpc_case_t;
extern mpc_case_t mpc_suite[];
extern char mpc_app_buf[sizeof(wifi_app_t) + MPC_PAD];
extern char mpc_dev_buf[sizeof(wifi_csi_dev_t) + MPC_PAD];
extern queue_t mpc_queue;
extern csi_session_t *mpc_sess[MPC_MAXS];
extern int mpc_queue_null, mpc_npub, mpc_pub_sess[16]; extern void *mpc_pub_dev[16];
extern "C" void mpc_call(wifi_app_t *app, wifi_csi_dev_t *dev);
void construct_process_csi_data_input(const mpc_case_t *tc);
#endif
