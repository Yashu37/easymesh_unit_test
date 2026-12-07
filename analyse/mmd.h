/* mmd.h - plumbing for the memwraptool_monitor_done_event harness (OneWifi source/apps/memwraptool/wifi_memwraptool.c). */
#ifndef MMD_H
#define MMD_H
#include <stddef.h>
#include <stdbool.h>
typedef struct {
    unsigned int rss_check_interval;
    unsigned int rss_threshold;
    unsigned int rss_maxlimit;
    unsigned int heapwalk_duration;
    unsigned int heapwalk_interval;
    bool enable;
} __attribute__((packed)) memwraptool_config_t;
typedef struct { bool memwraptool_app_rfc; } wifi_rfc_dml_parameters_t;
typedef struct { struct { union { memwraptool_config_t memwraptool; } u; } data; } wifi_app_t;
#define MMD_CMD_SZ 256     /* = sizeof(cmd) */
#define MMD_PAD    64
typedef struct {
    const char *test_name;
    unsigned int v[5];    /* app settings: check_interval, threshold, maxlimit, duration, interval */
    bool rfc;             /* memwraptool_app_rfc */
    int  sys_ret;         /* v_secure_system_fn return value */
} mmd_case_t;
extern mmd_case_t mmd_suite[];
extern char mmd_cmd_slot[MMD_CMD_SZ + MMD_PAD];
extern char mmd_apps_buf[sizeof(wifi_app_t) + MMD_PAD];
extern char mmd_rfc_buf[sizeof(wifi_rfc_dml_parameters_t) + MMD_PAD];
extern wifi_rfc_dml_parameters_t *mmd_rfc;
extern int  mmd_sys_calls, mmd_sys_ret;
extern char mmd_sys_cmd[MMD_CMD_SZ];
extern size_t mmd_cmd_len;
extern "C" int mmd_call(wifi_app_t *apps);
void construct_memwraptool_monitor_done_event_input(const mmd_case_t *tc);
int  test_memwraptool_monitor_done_event(const mmd_case_t *tc);
extern "C" void run_all_tests_memwraptool_monitor_done_event(void);
#endif
