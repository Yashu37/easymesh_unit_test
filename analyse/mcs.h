/* mcs.h - plumbing for the csi_get_session harness (OneWifi source/apps/motion/wifi_motion.c).
 * csi_session_t is declared exactly like wifi_motion.h.  The queue stand-in follows source/utils/collection.c: queue_count(NULL) is 0, queue_push puts the new element
 * at the head (index 0) and dereferences the queue (a NULL queue crashes exactly like q->head does there). */
#ifndef MCS_H
#define MCS_H
#include <stddef.h>
#include <stdbool.h>
#include <sys/time.h>
#define MAX_CSI_CLIENTS_PER_SESSION 50
#define MIN_CSI_INTERVAL 100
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
struct wifi_app { struct { struct { struct { queue_t *csi_session_queue; } motion; } u; } data; };
typedef struct { struct { int dummy; } apps_mgr; } wifi_ctrl_t;

#define MCS_SLOT_SZ 64      /* = sizeof(fifo_path) */
#define MCS_PAD     64
#define MCS_MAXS    3
typedef struct {
    const char *test_name;
    int create;             /* create argument */
    int num;                /* csi_session_number argument */
    int q[MCS_MAXS];        /* session numbers already queued (index 0 = head), 0x7FFF0000 = unused slot, 0x7FFF0001 = NULL entry */
    int queue_null;         /* 0 queue present, 1 ctrl NULL, 2 app NULL, 3 the app's queue pointer NULL (get_csi_session_queue() returns NULL for all three) */
    int malloc_fail;        /* the session malloc fails */
    int mkfifo_mode;        /* 0 succeeds, 1 fails with EEXIST, 2 fails with EACCES */
    int push_fail;          /* queue_push fails (returns -1) */
} mcs_case_t;
#define UNUSED 0x7FFF0000
#define NULLE  0x7FFF0001
extern mcs_case_t mcs_suite[];
extern char   mcs_slot[MCS_SLOT_SZ + MCS_PAD];
extern char   mcs_ctrl_buf[sizeof(wifi_ctrl_t) + MCS_PAD];
extern char   mcs_app_buf[sizeof(wifi_app_t) + MCS_PAD];
extern queue_t mcs_queue;
extern csi_session_t *mcs_pre[MCS_MAXS];
extern int  mcs_queue_null, mcs_malloc_fail, mcs_mkfifo_mode, mcs_push_fail;
extern int  mcs_mallocs, mcs_frees, mcs_mkfifos, mcs_mkfifo_mode_arg, mcs_pushes, mcs_unlinks;
extern char mcs_unlink_path[MCS_SLOT_SZ];
extern char mcs_mkfifo_path[MCS_SLOT_SZ];
extern void *mcs_last_malloc;
extern "C" csi_session_t *mcs_call(bool create, int num);
void construct_csi_get_session_input(const mcs_case_t *tc);
int  test_csi_get_session(const mcs_case_t *tc);
extern "C" void run_all_tests_csi_get_session(void);
#endif
