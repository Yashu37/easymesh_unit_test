/* mps.h - plumbing for the pipeSignalHandler harness (OneWifi source/apps/motion/wifi_motion.c).  csi_session_t is declared exactly like wifi_motion.h. */
#ifndef MPS_H
#define MPS_H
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
#define MPS_SLOT_SZ 64      /* = sizeof(fifo_path) */
#define MPS_PAD     64
#define MPS_MAXS    4
typedef struct { int present; int num; int fd; } mps_sess_t;
typedef struct {
    const char *test_name;
    mps_sess_t s[MPS_MAXS];  /* queue contents in order */
    int null_entry;          /* index of a queue entry replaced by NULL (-1 none) */
    int queue_null;          /* get_csi_session_queue() returns NULL */
} mps_case_t;
extern mps_case_t mps_suite[];
extern char mps_slot[MPS_SLOT_SZ + MPS_PAD];
extern queue_t mps_queue;
extern csi_session_t *mps_sess[MPS_MAXS];
extern int  mps_nclose, mps_close_fd[16], mps_nunlink; extern char mps_unlink_path[16][64]; extern int mps_queue_null;
extern "C" void mps_call(int sig);
void construct_pipeSignalHandler_input(const mps_case_t *tc);
#endif
