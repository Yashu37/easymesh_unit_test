/* mwa.h - plumbing for the webconfig_hal_csi_apply harness (OneWifi source/apps/motion/wifi_motion.c).  csi_data_t is declared like source/core/wifi_ctrl.h (CSI_CLIENT_PER_SESSION = MAX_NUM_CSI_CLIENTS = 5);
 * the decoded subdoc data is a reduced stand-in carrying only csi_data_queue.  The queue stand-in follows source/utils/collection.c (push at the head, remove shifts). */
#ifndef MWA_H
#define MWA_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#define CSI_CLIENT_PER_SESSION 5
#define MAX_NUM_CSI_CLIENTS 5
typedef unsigned char mac_address_t[6];
typedef char mac_addr_str_t[18];
typedef struct { unsigned long csi_session_num; bool enabled; unsigned int csi_client_count; mac_address_t csi_client_list[CSI_CLIENT_PER_SESSION]; } csi_data_t;
typedef struct { void *items[16]; int n; } queue_t;
typedef struct { queue_t *csi_data_queue; } webconfig_subdoc_decoded_data_t;

#define MWA_PAD  64
#define MWA_MAXS 4
typedef struct { int present; unsigned long num; int enabled; int count; int base; } mwa_sess_t;
typedef struct {
    const char *test_name;
    int data_null, cur_null, new_null, mfail;       /* mfail: 1 first malloc fails, 2 second malloc fails */
    mwa_sess_t cur[MWA_MAXS], nw[MWA_MAXS];          /* macs are {0xAA, base, 0,0,0, index}; heap blocks are exactly sizeof(csi_data_t) */
    int null_cur, null_new;                          /* index of a queue entry replaced by NULL (-1 none) */
} mwa_case_t;
extern mwa_case_t mwa_suite[];
extern char mwa_data_buf[sizeof(webconfig_subdoc_decoded_data_t) + MWA_PAD];
extern queue_t mwa_cur_queue, mwa_new_queue;
extern int  mwa_cur_null, mwa_mfail, mwa_mcount, mwa_ncalls; extern char mwa_calls[64][160];
extern "C" int mwa_call(webconfig_subdoc_decoded_data_t *data);
void construct_webconfig_hal_csi_apply_input(const mwa_case_t *tc);
#endif
