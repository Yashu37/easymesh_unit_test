/* mcx.h - plumbing for the csi_set_handler harness (OneWifi source/apps/motion/wifi_motion.c).
 * csi_data_t is declared like source/core/wifi_ctrl.h (CSI_CLIENT_PER_SESSION = MAX_NUM_CSI_CLIENTS = 5); raw_data_t / bus_error_t / bus_data_type_t carry the values of
 * source/platform/common/bus_common.h.  The queue stand-in follows source/utils/collection.c: queue_push puts the new element at the head (index 0), queue_destroy frees the
 * elements' data and the queue. */
#ifndef MCX_H
#define MCX_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#define CSI_CLIENT_PER_SESSION 5
#define MAX_NUM_CSI_CLIENTS 5
typedef unsigned char mac_address_t[6];
typedef unsigned char mac_addr_t[6];
typedef struct { unsigned long csi_session_num; bool enabled; unsigned int csi_client_count; mac_address_t csi_client_list[CSI_CLIENT_PER_SESSION]; } csi_data_t;
typedef struct { void *items[16]; int n; } queue_t;
typedef enum { bus_error_success = 0, bus_error_general = 1, bus_error_invalid_input, bus_error_not_inttialized, bus_error_out_of_resources } bus_error_t;
typedef enum { bus_data_type_boolean = 0x500, bus_data_type_char, bus_data_type_byte, bus_data_type_int8, bus_data_type_uint8, bus_data_type_int16, bus_data_type_uint16,
               bus_data_type_int32, bus_data_type_uint32, bus_data_type_init64, bus_data_type_uint64, bus_data_type_single, bus_data_type_double, bus_data_type_datetime,
               bus_data_type_string } bus_data_type_t;
typedef union { bool b; uint32_t u32; void *bytes; uint64_t u64; double f64; } raw_data_format_t;
typedef struct { bus_data_type_t data_type; raw_data_format_t raw_data; unsigned int raw_data_len; } raw_data_t;
typedef struct { void *handle; } bus_user_data_t;

#define MCX_PAD   64
#define MCX_NBUF  1024
#define MCX_MAXS  3
typedef struct { int present; unsigned long num; int enabled; int nclients; int base; } mcx_sess_t;
typedef struct {
    const char *test_name;
    const char *name;        /* event name (NULL allowed) */
    int         ptype;       /* 0 string, 1 boolean, 2 uint32 (wrong type for both parameters) */
    const char *pstr;        /* string value (NULL = bytes pointer NULL) */
    int         pbool;       /* boolean value */
    mcx_sess_t  s[MCX_MAXS]; /* motion queue contents in order; macs are {0xAA, base, 0, 0, 0, index} */
    int         mq_null;     /* the motion csi data queue is NULL (update_csi_local_queue_from_motion_queue fails) */
} mcx_case_t;
extern mcx_case_t mcx_suite[];
extern char   mcx_name[MCX_NBUF];
extern char   mcx_str[MCX_NBUF];
extern char   mcx_pdata_buf[sizeof(raw_data_t) + MCX_PAD];
extern char   mcx_udata_buf[sizeof(bus_user_data_t) + MCX_PAD];
extern queue_t mcx_motion_queue;
extern csi_data_t *mcx_motion[MCX_MAXS];
extern int  mcx_mq_null, mcx_pushes, mcx_push_n, mcx_destroys, mcx_creates;
extern csi_data_t mcx_push_snap[16];
extern "C" int mcx_call(char *name, raw_data_t *p, bus_user_data_t *u);
void construct_csi_set_handler_input(const mcx_case_t *tc);
int  test_csi_set_handler(const mcx_case_t *tc);
extern "C" void run_all_tests_csi_set_handler(void);
#endif
