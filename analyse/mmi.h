/* mmi.h - plumbing for the motion_init harness (OneWifi source/apps/motion/wifi_motion.c).  The motion app data, bus descriptor and bus_data_element_t are reduced stand-ins that keep only
 * what motion_init touches (the element table keeps the same shape: name, type, six handler slots, speed, table flag, a property descriptor). */
#ifndef MMI_H
#define MMI_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>
typedef unsigned char mac_addr_t[6];
typedef struct { int dummy; } queue_t;
typedef int bus_handle_t;
typedef enum { bus_error_success = 0, bus_error_general = 1 } bus_error_t;
typedef enum { bus_element_type_property = 1, bus_element_type_table, bus_element_type_event } bus_element_type_t;
typedef enum { bus_data_type_boolean = 0x500, bus_data_type_uint32 = 0x508, bus_data_type_string = 0x50e, bus_data_type_bytes = 0x510, bus_data_type_object = 0x511 } bus_data_type_t;
typedef enum { slow_speed = 1 } bus_speed_t;
#define ZERO_TABLE 0
typedef void (*mmi_fn_t)(void);
typedef struct { bus_data_type_t type; bool access; int a, b, c; void *d; } mmi_prop_t;
typedef struct {
    const char *name; bus_element_type_t type; mmi_fn_t cb[6]; bus_speed_t speed; int zero_table; mmi_prop_t prop;
} bus_data_element_t;
typedef struct { int (*bus_open_fn)(bus_handle_t *, const char *); int (*bus_reg_data_element_fn)(bus_handle_t *, bus_data_element_t *, uint32_t); int (*bus_close_fn)(bus_handle_t *); } bus_desc_t;
typedef struct { int dummy; } wifi_apps_mgr_t;
typedef struct { wifi_apps_mgr_t apps_mgr; } wifi_ctrl_t;
typedef struct {
    struct { int (*csi_start_fn)(void *, unsigned int, mac_addr_t, int); int (*csi_stop_fn)(void *, unsigned int, mac_addr_t, int); } csi_fns;
    pthread_mutex_t lock;
    bus_handle_t handle;
    int paused;
    queue_t *csi_session_queue;
    queue_t *csi_data_queue;
    struct wifi_app *csi_app;
} motion_data_t;
typedef struct wifi_app { struct { struct { motion_data_t motion; } u; } data; } wifi_app_t;

#define MMI_PAD 64
typedef struct {
    const char *test_name;
    int ctrl_null;      /* get_wifictrl_obj() returns NULL */
    int csi_null;       /* get_app_by_inst(csi) returns NULL */
    int q_fail;         /* 0 none, 1 first queue_create fails, 2 second queue_create fails */
    int appinit_ret;    /* app_init() return value */
    int open_rc;        /* bus_open_fn return code */
    int reg_rc;         /* bus_reg_data_element_fn return code */
    unsigned flag;      /* create_flag */
    int app_null;       /* app argument is NULL */
    int close_rc;       /* bus_close_fn return code */
} mmi_case_t;
extern mmi_case_t mmi_suite[];
extern char mmi_app_buf[sizeof(wifi_app_t) + MMI_PAD];
extern char mmi_ctrl_buf[sizeof(wifi_ctrl_t) + MMI_PAD];
extern char mmi_csiapp_buf[sizeof(wifi_app_t) + MMI_PAD];
extern int  mmi_qlive, mmi_qcreates, mmi_ctrl_null, mmi_csi_null, mmi_q_fail, mmi_appinit_ret, mmi_open_rc, mmi_reg_rc;
extern int  mmi_appinit_calls; extern unsigned mmi_appinit_flag; extern void *mmi_appinit_app;
extern int  mmi_close_rc, mmi_close_calls; extern bus_handle_t *mmi_close_handle;
extern int  mmi_open_calls, mmi_reg_calls, mmi_reg_n, mmi_sig_calls, mmi_sig_num; extern void *mmi_sig_handler;
extern char mmi_open_name[64];
extern bus_data_element_t mmi_reg_snap[8];
extern "C" int mmi_call(wifi_app_t *app, unsigned int flag);
void construct_motion_init_input(const mmi_case_t *tc);
#endif
