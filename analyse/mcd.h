/* mcd.h - plumbing for the csi_del_session harness (OneWifi source/apps/motion/wifi_motion.c).
 * csi_session_t is declared exactly like wifi_motion.h; the queue, apps manager and csi app are stand-ins that carry only what the function touches. */
#ifndef MCD_H
#define MCD_H
#include <stddef.h>
#include <stdbool.h>
#include <sys/time.h>
#define MAX_CSI_CLIENTS_PER_SESSION 50
typedef unsigned char mac_address_t[6];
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
struct wifi_app {
    struct { struct {
        struct { queue_t *csi_session_queue; int paused; wifi_app_t *csi_app; } motion;
        struct { struct { void (*csi_stop_fn)(wifi_app_t *, int, unsigned char *, int); } csi_fns; } csi;
    } u; } data;
};
typedef struct { struct { int dummy; } apps_mgr; } wifi_ctrl_t;

#define MCD_SLOT_SZ 64      /* = sizeof(fifo_path) */
#define MCD_PAD     64
#define MCD_MAXS    4
typedef struct { int present; int num; int enable; int sub; int nmac; int conn; int base; int fd; } mcd_sess_t;
/* conn: 0 no mac connected, 1 all connected, 2 only even indexes connected; base: first byte after 0xAA of every mac (sessions with the same base share macs) */
typedef struct {
    const char *test_name;
    int target;             /* session number passed to csi_del_session */
    mcd_sess_t s[MCD_MAXS]; /* queue contents in order */
    int null_entry;         /* index of a queue entry replaced by NULL (-1 none) */
    int ctrl_null;          /* get_wifictrl_obj() returns NULL */
    int app_null;           /* get_app_by_inst() returns NULL */
    int csi_app_null;       /* motion app has no csi app */
    int paused;             /* motion app paused */
} mcd_case_t;
extern mcd_case_t mcd_suite[];
extern char   mcd_slot[MCD_SLOT_SZ + MCD_PAD];
extern char   mcd_ctrl_buf[sizeof(wifi_ctrl_t) + MCD_PAD];
extern char   mcd_app_buf[sizeof(wifi_app_t) + MCD_PAD];
extern char   mcd_csiapp_buf[sizeof(wifi_app_t) + MCD_PAD];
extern queue_t mcd_queue;
extern csi_session_t *mcd_sess[MCD_MAXS];
extern int  mcd_frees, mcd_freed_num, mcd_unlinks, mcd_closes, mcd_close_fd, mcd_nstops, mcd_ctrl_null, mcd_app_null;
extern char mcd_unlink_path[MCD_SLOT_SZ];
extern int  mcd_stop_ap[64], mcd_stop_inst[64];
extern unsigned char mcd_stop_mac[64][6];
extern int  mcd_open_fd[MCD_MAXS];
extern "C" void mcd_call(int num);
void construct_csi_del_session_input(const mcd_case_t *tc);
int  test_csi_del_session(const mcd_case_t *tc);
extern "C" void run_all_tests_csi_del_session(void);
#endif
