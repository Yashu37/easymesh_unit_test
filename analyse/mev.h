/* mev.h - plumbing for the eventHandler harness (OneWifi source/apps/motion/wifi_motion.c).  csi_session_t is declared exactly like wifi_motion.h; bus_error_t / bus_event_sub_action_t carry the
 * values of source/platform/common/bus_common.h; MAX_CSI_INTERVAL 30000 / MIN_CSI_INTERVAL 100 as in include/wifi_base.h / wifi_motion.c. */
#ifndef MEV_H
#define MEV_H
#include <stddef.h>
#include <stdint.h>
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
typedef enum { bus_error_success = 0, bus_error_general = 1, bus_error_invalid_input } bus_error_t;
typedef enum { bus_event_action_subscribe = 0, bus_event_action_unsubscribe } bus_event_sub_action_t;

#define MEV_NAME 512
#define MEV_PAD  64
#define MEV_MAXS 3
typedef struct { int present; int num; int subscribed; } mev_sess_t;
typedef struct {
    const char *test_name;
    const char *name;           /* event name (NULL allowed) */
    int         action;         /* 0 subscribe, 1 unsubscribe */
    int         interval;
    int         auto_null;      /* autoPublish pointer NULL */
    mev_sess_t  s[MEV_MAXS];    /* session queue contents */
} mev_case_t;
extern mev_case_t mev_suite[];
extern char mev_name[MEV_NAME];
extern char mev_auto_buf[16 + MEV_PAD];
extern csi_session_t *mev_sess[MEV_MAXS];
extern int  mev_ncalls; extern char mev_calls[8]; extern int mev_call_a[8], mev_call_b[8];
extern char mev_log[512];
extern "C" int mev_call(char *name, int action, int interval, bool *ap);
void construct_eventHandler_input(const mev_case_t *tc);
#endif
