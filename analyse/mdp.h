/* mdp.h - plumbing for the do_pipe_publish harness (OneWifi source/apps/motion/wifi_motion.c).  csi_session_t is declared exactly like wifi_motion.h. */
#ifndef MDP_H
#define MDP_H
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

#define MDP_SLOT_SZ 64      /* = sizeof(fifo_path) */
#define MDP_PAD     64
#define MDP_BUF     256
typedef struct {
    const char *test_name;
    int csi_null;       /* csi pointer is NULL */
    int fd;             /* csi->csi_fd on entry */
    int sess;           /* csi->csi_sess_number */
    int open_ret;       /* value the open() stand-in returns (-1 = failure) */
    int write_ret;      /* value the write() stand-in returns (-1 = failure) */
    int len;            /* len argument; the buffer holds exactly len bytes (poisoned after) */
    int null_buf;       /* buffer pointer NULL (len must be 0) */
} mdp_case_t;
extern mdp_case_t mdp_suite[];
extern char mdp_slot[MDP_SLOT_SZ + MDP_PAD];
extern char mdp_buf[MDP_BUF + MDP_PAD];
extern char mdp_csi_buf[sizeof(csi_session_t) + MDP_PAD];
extern int  mdp_opens, mdp_writes, mdp_open_ret, mdp_write_ret, mdp_wfd, mdp_wlen;
extern char mdp_open_path[128];
extern "C" int mdp_call(char *buffer, size_t len, csi_session_t *csi);
void construct_do_pipe_publish_input(const mdp_case_t *tc);
#endif
