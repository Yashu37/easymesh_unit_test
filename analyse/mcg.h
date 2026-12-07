/* mcg.h - plumbing for the csi_get_handler harness (OneWifi source/apps/motion/wifi_motion.c).
 * raw_data_t / bus_error_t / bus_data_type_t carry the values of source/platform/common/bus_common.h, csi_data_t is declared like source/core/wifi_ctrl.h
 * (CSI_CLIENT_PER_SESSION = 5); the queue is an array stand-in. */
#ifndef MCG_H
#define MCG_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#define CSI_CLIENT_PER_SESSION 5
typedef unsigned char mac_address_t[6];
typedef char mac_addr_str_t[18];
typedef struct { unsigned long csi_session_num; bool enabled; unsigned int csi_client_count; mac_address_t csi_client_list[CSI_CLIENT_PER_SESSION]; } csi_data_t;
typedef struct { void *items[8]; int n; } queue_t;
typedef enum { bus_error_success = 0, bus_error_general = 1, bus_error_invalid_input, bus_error_not_inttialized, bus_error_out_of_resources } bus_error_t;
typedef enum { bus_data_type_boolean = 0x500, bus_data_type_char, bus_data_type_byte, bus_data_type_int8, bus_data_type_uint8, bus_data_type_int16, bus_data_type_uint16,
               bus_data_type_int32, bus_data_type_uint32, bus_data_type_init64, bus_data_type_uint64, bus_data_type_single, bus_data_type_double, bus_data_type_datetime,
               bus_data_type_string } bus_data_type_t;
typedef union { bool b; uint32_t u32; void *bytes; uint64_t u64; double f64; } raw_data_format_t;
typedef struct { bus_data_type_t data_type; raw_data_format_t raw_data; unsigned int raw_data_len; } raw_data_t;
typedef struct { void *handle; } bus_user_data_t;

#define MCG_TMP_SZ 128     /* = sizeof(tmp_cli_list) */
#define MCG_MAC_SZ 18      /* = sizeof(mac_str) */
#define MCG_PAD    64
#define MCG_MAXS   3
typedef struct { int present; unsigned long num; int enabled; int nclients; int base; } mcg_sess_t;
typedef struct {
    const char *test_name;
    const char *name;        /* event name passed in (NULL allowed) */
    mcg_sess_t s[MCG_MAXS];  /* queue contents in order */
    int null_entry;          /* index into s replaced by a NULL queue entry (-1 none) */
    int queue_null;          /* get_csi_data_queue() returns NULL */
    int malloc_fail;         /* the string copy malloc fails */
} mcg_case_t;
extern mcg_case_t mcg_suite[];
extern char   mcg_tmp_slot[MCG_TMP_SZ + MCG_PAD];
extern char   mcg_mac_slot[MCG_MAC_SZ + MCG_PAD];
extern char   mcg_pdata_buf[sizeof(raw_data_t) + MCG_PAD];
extern char   mcg_udata_buf[sizeof(bus_user_data_t) + MCG_PAD];
extern queue_t mcg_queue;
extern csi_data_t *mcg_sess[MCG_MAXS];
extern int    mcg_queue_null, mcg_malloc_fail, mcg_allocs;
extern "C" int mcg_call(char *name, raw_data_t *p, bus_user_data_t *u);
void construct_csi_get_handler_input(const mcg_case_t *tc);
int  test_csi_get_handler(const mcg_case_t *tc);
extern "C" void run_all_tests_csi_get_handler(void);
#endif
